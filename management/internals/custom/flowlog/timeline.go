package flowlog

// [custom] flow logging: summed traffic for long time ranges. The raw events endpoint pages
// through single events, which is fine for an hour but not for days; these two answer from
// SQL aggregates instead – raw rows where they still exist (retention), the hourly rollup
// before that.
//
//   GET /api/events/network-traffic/timeline?start_date&end_date&step=<seconds>
//     bytes / connections / drops per time bucket and destination; a connection reported
//     by several peers (both ends, routing peers) is counted once (largest report).
//   GET /api/events/network-traffic/aggregate?start_date&end_date
//     the range's traffic summed per (reporter, direction, protocol, source, destination,
//     port, resources, policy), as ordinary traffic events with window = the range.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	minuteMs = int64(time.Minute / time.Millisecond)
	// MaxTimelineBuckets limits one timeline request.
	MaxTimelineBuckets = 5000
	// MaxAggregateRows limits one aggregate response (the rest is counted in total_records).
	MaxAggregateRows = 50000
	maxAggregateSpan = 400 * 24 * time.Hour
)

// TimelineRow is one bucket's traffic to one destination.
type TimelineRow struct {
	// T is the bucket start, unix ms.
	T int64 `json:"t"`
	// DstIP is the destination address; DstID the NetBird peer or resource ID when known.
	DstIP   string `json:"dst_ip"`
	DstID   string `json:"dst_id,omitempty"`
	DstType string `json:"dst_type,omitempty"`
	Bytes   int64  `json:"bytes"`
	Conns   int64  `json:"conns"`
	Drops   int64  `json:"drops"`
}

// TimelineResponse is the answer of the timeline endpoint.
type TimelineResponse struct {
	Step int64 `json:"step"`
	// Oldest is the first event time the server still has (raw or hourly), unix ms; 0 = none.
	Oldest int64 `json:"oldest"`
	// RawSince is the first raw event time, unix ms: buckets below one hour have no data before it.
	RawSince int64         `json:"raw_since"`
	Data     []TimelineRow `json:"data"`
}

/* ---------------- store ---------------- */

func (s *Store) minTS(ctx context.Context, accountID string) (int64, error) {
	var v sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT min(ts) FROM flows WHERE account_id = ?`, accountID).Scan(&v); err != nil {
		return 0, err
	}
	return v.Int64, nil
}

func (s *Store) minHour(ctx context.Context, accountID string) (int64, error) {
	var v sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT min(hour) FROM flows_hourly WHERE account_id = ?`, accountID).Scan(&v); err != nil {
		return 0, err
	}
	return v.Int64, nil
}

func (s *Store) rollupUntil(ctx context.Context) (int64, error) {
	v, err := s.meta(ctx, "rollup_done_until")
	if err != nil || v == "" {
		return 0, err
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n, nil
}

// timelineSQL: per bucket and reporter summed, then the largest report per connection key,
// then summed per destination. %[1]s = time column, %[2]s = table, %[3]s = port expression.
const timelineSQL = `
SELECT b, dst_ip, dres, sum(bytes), sum(conns), sum(drops) FROM (
	SELECT b, src_ip, dst_ip, port, protocol, max(dres) AS dres, max(bytes) AS bytes, max(conns) AS conns,
		max(drops) AS drops FROM (
		SELECT %[1]s - (%[1]s %% ?) AS b, peer_id, src_ip, dst_ip, %[3]s AS port, protocol,
			coalesce(dst_resource, '') AS dres, sum(rx_bytes + tx_bytes) AS bytes,
			sum(max(starts, ends, CASE WHEN drops > 0 THEN 1 ELSE 0 END)) AS conns, sum(drops) AS drops
		FROM %[2]s WHERE account_id = ? AND %[1]s >= ? AND %[1]s < ?
		GROUP BY b, peer_id, src_ip, dst_ip, port, protocol, dres)
	GROUP BY b, src_ip, dst_ip, port, protocol)
GROUP BY b, dst_ip, dres ORDER BY b`

type timelineRaw struct {
	t                  int64
	dstIP, dstResource string
	bytes, conns, drop int64
}

func (s *Store) timeline(ctx context.Context, accountID string, hourly bool, step, from, to int64) ([]timelineRaw, error) {
	if to <= from {
		return nil, nil
	}
	q := fmt.Sprintf(timelineSQL, "ts", "flows", "coalesce(dst_port, -1)")
	if hourly {
		q = fmt.Sprintf(timelineSQL, "hour", "flows_hourly", "dst_port")
	}
	rs, err := s.db.QueryContext(ctx, q, step, accountID, from, to)
	if err != nil {
		return nil, fmt.Errorf("timeline: %w", err)
	}
	defer rs.Close()
	var out []timelineRaw
	for rs.Next() {
		var r timelineRaw
		if err := rs.Scan(&r.t, &r.dstIP, &r.dstResource, &r.bytes, &r.conns, &r.drop); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

type aggKey struct {
	peer                          string
	direction, protocol, port     int
	src, dst, srcRes, dstRes, rid string
}

const aggRawSQL = `SELECT peer_id, direction, protocol, src_ip, dst_ip, coalesce(dst_port, -1), coalesce(src_resource, ''),
	coalesce(dst_resource, ''), coalesce(rule_id, ''), max(routed), sum(rx_packets), sum(tx_packets), sum(rx_bytes),
	sum(tx_bytes), sum(starts), sum(ends), sum(drops), max(ts)
	FROM flows WHERE account_id = ? AND ts >= ? AND ts < ?
	GROUP BY peer_id, direction, protocol, src_ip, dst_ip, coalesce(dst_port, -1), coalesce(src_resource, ''),
		coalesce(dst_resource, ''), coalesce(rule_id, '')`

const aggHourlySQL = `SELECT peer_id, direction, protocol, src_ip, dst_ip, dst_port, src_resource, dst_resource, '',
	max(routed), sum(rx_packets), sum(tx_packets), sum(rx_bytes), sum(tx_bytes), sum(starts), sum(ends), sum(drops),
	max(hour)
	FROM flows_hourly WHERE account_id = ? AND hour >= ? AND hour < ?
	GROUP BY peer_id, direction, protocol, src_ip, dst_ip, dst_port, src_resource, dst_resource`

// aggregate sums rows of both tables into acc (keyed, so a range split between them adds up).
func (s *Store) aggregate(ctx context.Context, acc map[aggKey]*Row, accountID string, hourly bool, from, to int64) error {
	if to <= from {
		return nil
	}
	q := aggRawSQL
	if hourly {
		q = aggHourlySQL
	}
	rs, err := s.db.QueryContext(ctx, q, accountID, from, to)
	if err != nil {
		return fmt.Errorf("aggregate: %w", err)
	}
	defer rs.Close()
	for rs.Next() {
		var k aggKey
		var routed int
		var rxp, txp, rxb, txb, st, en, dr uint64
		var last int64
		if err := rs.Scan(&k.peer, &k.direction, &k.protocol, &k.src, &k.dst, &k.port, &k.srcRes, &k.dstRes, &k.rid,
			&routed, &rxp, &txp, &rxb, &txb, &st, &en, &dr, &last); err != nil {
			return err
		}
		r, ok := acc[k]
		if !ok {
			r = &Row{PeerID: k.peer, Direction: k.direction, Protocol: k.protocol, SrcIP: k.src, DstIP: k.dst,
				SrcResource: k.srcRes, DstResource: k.dstRes, RuleID: k.rid}
			if k.port >= 0 {
				p := k.port
				r.DstPort = &p
			}
			acc[k] = r
		}
		r.Routed = r.Routed || routed == 1
		r.RxPackets += rxp
		r.TxPackets += txp
		r.RxBytes += rxb
		r.TxBytes += txb
		r.Starts += st
		r.Ends += en
		r.Drops += dr
		if last > r.TS {
			r.TS = last
		}
	}
	return rs.Err()
}

/* ---------------- service ---------------- */

// Timeline answers the timeline endpoint. Steps of whole hours read the hourly rollup up to
// where it is done, raw rows after that; shorter steps read raw rows only.
func (s *Service) Timeline(ctx context.Context, accountID, userID string, from, to time.Time, step time.Duration) (*TimelineResponse, error) {
	snap, err := s.enricher.get(ctx, accountID, userID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "load account data: %v", err)
	}
	stepMs := step.Milliseconds()
	f, t := from.UnixMilli(), to.UnixMilli()
	f -= f % stepMs
	rawSince, err := s.flows.minTS(ctx, accountID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "timeline: %v", err)
	}
	firstHour, err := s.flows.minHour(ctx, accountID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "timeline: %v", err)
	}
	resp := &TimelineResponse{Step: stepMs / 1000, RawSince: rawSince, Oldest: rawSince, Data: []TimelineRow{}}
	if firstHour > 0 && (resp.Oldest == 0 || firstHour < resp.Oldest) {
		resp.Oldest = firstHour
	}
	var rows []timelineRaw
	split := f
	if stepMs%hourMs == 0 {
		until, err := s.flows.rollupUntil(ctx)
		if err != nil {
			return nil, status.Errorf(status.Internal, "timeline: %v", err)
		}
		split = min(max(until, f), t)
		if rows, err = s.flows.timeline(ctx, accountID, true, stepMs, f, split); err != nil {
			return nil, status.Errorf(status.Internal, "%v", err)
		}
	}
	raw, err := s.flows.timeline(ctx, accountID, false, stepMs, split, t)
	if err != nil {
		return nil, status.Errorf(status.Internal, "%v", err)
	}
	rows = append(rows, raw...)
	for _, r := range rows {
		ip, _ := netip.ParseAddr(r.dstIP)
		ep := snap.resolve(ip, r.dstResource, nil)
		row := TimelineRow{T: r.t, DstIP: r.dstIP, Bytes: r.bytes, Conns: r.conns, Drops: r.drop}
		switch ep.typ {
		case TypePeer, TypeHostResource, TypeSubnetResource:
			row.DstID, row.DstType = ep.id, ep.typ
		}
		resp.Data = append(resp.Data, row)
	}
	return resp, nil
}

// Aggregate answers the aggregate endpoint: raw rows where retention still has them, the
// hourly rollup (whole hours, no policy) before that.
func (s *Service) Aggregate(ctx context.Context, accountID, userID string, from, to time.Time) (*api.NetworkTrafficEventsResponse, error) {
	snap, err := s.enricher.get(ctx, accountID, userID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "load account data: %v", err)
	}
	f, t := from.UnixMilli(), to.UnixMilli()
	rawSince, err := s.flows.minTS(ctx, accountID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "aggregate: %v", err)
	}
	// raw rows from the hour of the oldest raw row on; the hourly rollup for whole hours before
	split := f
	if rawSince == 0 {
		split = t
	} else if rawSince > f {
		split = min(max(rawSince-rawSince%hourMs, f), t)
	}
	acc := map[aggKey]*Row{}
	if split > f {
		if err := s.flows.aggregate(ctx, acc, accountID, true, f-f%hourMs, split); err != nil {
			return nil, status.Errorf(status.Internal, "%v", err)
		}
	}
	if err := s.flows.aggregate(ctx, acc, accountID, false, split, t); err != nil {
		return nil, status.Errorf(status.Internal, "%v", err)
	}
	resp := &api.NetworkTrafficEventsResponse{Data: make([]api.NetworkTrafficEvent, 0, min(len(acc), MaxAggregateRows)),
		Page: 1, TotalRecords: len(acc), TotalPages: 1}
	for k, r := range acc {
		if len(resp.Data) >= MaxAggregateRows {
			break
		}
		r.AccountID = accountID
		r.WindowStart, r.WindowEnd = f, t
		// a stable, unique ID per key and range (the dashboard keys rows by flow_id)
		sum := sha256.Sum256([]byte(fmt.Sprintf("%v|%d|%d", k, f, t)))
		r.EventID = sum[:16]
		resp.Data = append(resp.Data, s.enricher.event(snap, *r))
	}
	resp.PageSize = len(resp.Data)
	return resp, nil
}

/* ---------------- HTTP ---------------- */

func parseRange(r *http.Request) (time.Time, time.Time, error) {
	v := r.URL.Query()
	var out [2]time.Time
	for i, name := range []string{"start_date", "end_date"} {
		t, err := time.Parse(time.RFC3339, v.Get(name))
		if err != nil {
			return out[0], out[1], status.Errorf(status.BadRequest, "invalid %s", name)
		}
		out[i] = t
	}
	if !out[1].After(out[0]) {
		return out[0], out[1], status.Errorf(status.BadRequest, "end_date must be after start_date")
	}
	if out[1].Sub(out[0]) > maxAggregateSpan {
		return out[0], out[1], status.Errorf(status.BadRequest, "range too long")
	}
	return out[0], out[1], nil
}

func (h *handlers) timeline(w http.ResponseWriter, r *http.Request) {
	accountID, userID, err := h.authorize(r, modules.Events)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	from, to, err := parseRange(r)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	sec, err := strconv.ParseInt(r.URL.Query().Get("step"), 10, 64)
	if err != nil || sec < 60 || sec%60 != 0 {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "step must be a multiple of 60 seconds"), w)
		return
	}
	step := time.Duration(sec) * time.Second
	if int64(to.Sub(from)/step) > MaxTimelineBuckets {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "too many buckets (max %d)", MaxTimelineBuckets), w)
		return
	}
	resp, err := h.svc.Timeline(r.Context(), accountID, userID, from, to, step)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *handlers) aggregate(w http.ResponseWriter, r *http.Request) {
	accountID, userID, err := h.authorize(r, modules.Events)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	from, to, err := parseRange(r)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	resp, err := h.svc.Aggregate(r.Context(), accountID, userID, from, to)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, resp)
}
