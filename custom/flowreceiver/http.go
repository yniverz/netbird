package main

// Read-only HTTP API for other tools (dashboards, maps):
//
//	GET /healthz
//	GET /api/status                  row count, time range, ICMP switch
//	GET /api/flows?since=&until=&after_id=&limit=&ip=&peer_id=&protocol=
//	                                 stored rows, oldest first; page with after_id = last id
//	GET /api/summary?since=&until=   rows merged per (src_ip, dst_ip, protocol, dst_port)
//	GET /api/live                    Server-Sent Events: one "flows" event per stored batch
//
// since/until: Go duration back from now (15m), RFC 3339, or unix milliseconds.

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

func serveHTTP(ctx context.Context, addr, token, dataDir string, db *sql.DB, live *liveHub) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		var n int64
		var oldest, newest sql.NullInt64
		if err := db.QueryRow(`SELECT count(*), min(window_start), max(window_end) FROM flows`).Scan(&n, &oldest, &newest); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"rows": n, "oldest": oldest.Int64, "newest": newest.Int64,
			"icmp_stored": (&icmpMode{path: filepath.Join(dataDir, "icmp-until")}).enabled(time.Now()),
		})
	})
	mux.HandleFunc("GET /api/flows", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		since, until, err := timeRange(q.Get("since"), q.Get("until"), time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		limit := atoiOr(q.Get("limit"), 1000)
		if limit < 1 || limit > 10000 {
			limit = 1000
		}
		where := []string{"window_end >= ?", "window_start <= ?", "id > ?"}
		args := []any{since, until, atoiOr(q.Get("after_id"), 0)}
		if ip := q.Get("ip"); ip != "" {
			where = append(where, "(src_ip = ? OR dst_ip = ?)")
			args = append(args, ip, ip)
		}
		if p := q.Get("peer_id"); p != "" {
			where = append(where, "peer_id = ?")
			args = append(args, p)
		}
		if p := q.Get("protocol"); p != "" {
			where = append(where, "protocol = ?")
			args = append(args, atoiOr(p, -1))
		}
		args = append(args, limit)
		rows, err := db.Query(`SELECT `+rowColumns+` FROM flows WHERE `+strings.Join(where, " AND ")+` ORDER BY id LIMIT ?`, args...)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := []flowRow{}
		for rows.Next() {
			fr, err := scanRow(rows)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			out = append(out, fr)
		}
		next := int64(0)
		if len(out) == limit {
			next = out[len(out)-1].ID
		}
		writeJSON(w, map[string]any{"rows": out, "next_after_id": next})
	})
	mux.HandleFunc("GET /api/summary", func(w http.ResponseWriter, r *http.Request) {
		since, until, err := timeRange(r.URL.Query().Get("since"), r.URL.Query().Get("until"), time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := summarize(db, since, until, 0)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"since": since, "until": until, "pairs": out})
	})
	mux.HandleFunc("GET /api/live", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		ch := live.subscribe()
		defer live.unsubscribe(ch)
		fmt.Fprint(w, ": connected\n\n")
		fl.Flush()
		ping := time.NewTicker(25 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ping.C:
				fmt.Fprint(w, ": ping\n\n")
			case rows := <-ch:
				b, _ := json.Marshal(rows)
				fmt.Fprintf(w, "event: flows\ndata: %s\n\n", b)
			}
			fl.Flush()
		}
	})

	h := http.Handler(mux)
	if token != "" {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if r.URL.Path != "/healthz" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mux.ServeHTTP(w, r)
		})
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type pairSummary struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	Protocol int    `json:"protocol"`
	DstPort  *int   `json:"dst_port,omitempty"`
	Rows     int64  `json:"rows"`
	Starts   int64  `json:"starts"`
	Ends     int64  `json:"ends"`
	Drops    int64  `json:"drops"`
	RxBytes  int64  `json:"rx_bytes"`
	TxBytes  int64  `json:"tx_bytes"`
	Peers    string `json:"reported_by"` // comma-separated peer IDs
	First    int64  `json:"first"`
	Last     int64  `json:"last"`
}

func summarize(db *sql.DB, since, until int64, limit int) ([]pairSummary, error) {
	q := `SELECT src_ip, dst_ip, protocol, dst_port, count(*), sum(starts), sum(ends), sum(drops),
		sum(rx_bytes), sum(tx_bytes), group_concat(DISTINCT peer_id), min(window_start), max(window_end)
		FROM flows WHERE window_end >= ? AND window_start <= ?
		GROUP BY src_ip, dst_ip, protocol, dst_port ORDER BY sum(rx_bytes)+sum(tx_bytes) DESC, sum(starts) DESC`
	args := []any{since, until}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []pairSummary{}
	for rows.Next() {
		var p pairSummary
		if err := rows.Scan(&p.SrcIP, &p.DstIP, &p.Protocol, &p.DstPort, &p.Rows, &p.Starts, &p.Ends, &p.Drops,
			&p.RxBytes, &p.TxBytes, &p.Peers, &p.First, &p.Last); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func timeRange(since, until string, def time.Duration) (int64, int64, error) {
	now := time.Now()
	s, err := parseTime(since, now.Add(-def), now)
	if err != nil {
		return 0, 0, fmt.Errorf("since: %w", err)
	}
	u, err := parseTime(until, now, now)
	if err != nil {
		return 0, 0, fmt.Errorf("until: %w", err)
	}
	return s.UnixMilli(), u.UnixMilli(), nil
}

func parseTime(v string, def, now time.Time) (time.Time, error) {
	if v == "" {
		return def, nil
	}
	if d, err := time.ParseDuration(v); err == nil {
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.UnixMilli(ms), nil
	}
	return time.Time{}, fmt.Errorf("%q is not a duration, RFC 3339 time or unix ms", v)
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// liveHub fans stored batches out to /api/live subscribers; slow ones miss batches.
type liveHub struct {
	mu   sync.Mutex
	subs map[chan []flowRow]struct{}
}

func newLiveHub() *liveHub { return &liveHub{subs: map[chan []flowRow]struct{}{}} }

func (h *liveHub) subscribe() chan []flowRow {
	ch := make(chan []flowRow, 16)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *liveHub) unsubscribe(ch chan []flowRow) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *liveHub) publish(rows []flowRow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- rows:
		default:
		}
	}
}
