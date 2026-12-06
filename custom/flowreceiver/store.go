package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS flows (
	id           INTEGER PRIMARY KEY,
	event_id     BLOB NOT NULL UNIQUE,
	received_at  INTEGER NOT NULL,  -- unix ms
	ts           INTEGER NOT NULL,  -- first event in the window, unix ms
	window_start INTEGER NOT NULL,
	window_end   INTEGER NOT NULL,
	peer_id      TEXT NOT NULL,     -- NetBird peer ID (token payload)
	peer_key     TEXT NOT NULL,     -- WireGuard public key, base64
	type         INTEGER NOT NULL,  -- 0 aggregated, 1 start, 2 end, 3 drop
	direction    INTEGER NOT NULL,  -- 1 ingress, 2 egress (seen from the reporting peer)
	protocol     INTEGER NOT NULL,  -- IP protocol number
	src_ip       TEXT NOT NULL,
	dst_ip       TEXT NOT NULL,
	src_port     INTEGER,
	dst_port     INTEGER,
	icmp_type    INTEGER,
	icmp_code    INTEGER,
	rule_id      TEXT,
	src_resource TEXT,
	dst_resource TEXT,
	rx_packets   INTEGER NOT NULL,
	tx_packets   INTEGER NOT NULL,
	rx_bytes     INTEGER NOT NULL,
	tx_bytes     INTEGER NOT NULL,
	starts       INTEGER NOT NULL,
	ends         INTEGER NOT NULL,
	drops        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_window ON flows(window_start);
CREATE INDEX IF NOT EXISTS flows_pair ON flows(src_ip, dst_ip);
`

// flowRow is one stored flow event; JSON names are the HTTP API's field names.
type flowRow struct {
	ID          int64  `json:"id"`
	EventID     []byte `json:"-"`
	ReceivedAt  int64  `json:"received_at"`
	TS          int64  `json:"ts"`
	WindowStart int64  `json:"window_start"`
	WindowEnd   int64  `json:"window_end"`
	PeerID      string `json:"peer_id"`
	PeerKey     string `json:"peer_key"`
	Type        int    `json:"type"`
	Direction   int    `json:"direction"`
	Protocol    int    `json:"protocol"`
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
	SrcPort     *int   `json:"src_port,omitempty"`
	DstPort     *int   `json:"dst_port,omitempty"`
	ICMPType    *int   `json:"icmp_type,omitempty"`
	ICMPCode    *int   `json:"icmp_code,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	SrcResource string `json:"src_resource,omitempty"`
	DstResource string `json:"dst_resource,omitempty"`
	RxPackets   uint64 `json:"rx_packets"`
	TxPackets   uint64 `json:"tx_packets"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
	Starts      uint64 `json:"starts"`
	Ends        uint64 `json:"ends"`
	Drops       uint64 `json:"drops"`
}

const rowColumns = `id, received_at, ts, window_start, window_end, peer_id, peer_key, type, direction, protocol,
	src_ip, dst_ip, src_port, dst_port, icmp_type, icmp_code, coalesce(rule_id,''), coalesce(src_resource,''),
	coalesce(dst_resource,''), rx_packets, tx_packets, rx_bytes, tx_bytes, starts, ends, drops`

func scanRow(s interface{ Scan(...any) error }) (flowRow, error) {
	var r flowRow
	err := s.Scan(&r.ID, &r.ReceivedAt, &r.TS, &r.WindowStart, &r.WindowEnd, &r.PeerID, &r.PeerKey, &r.Type,
		&r.Direction, &r.Protocol, &r.SrcIP, &r.DstIP, &r.SrcPort, &r.DstPort, &r.ICMPType, &r.ICMPCode,
		&r.RuleID, &r.SrcResource, &r.DstResource, &r.RxPackets, &r.TxPackets, &r.RxBytes, &r.TxBytes,
		&r.Starts, &r.Ends, &r.Drops)
	return r, err
}

func openStore(dataDir string, readOnly bool) (*sql.DB, error) {
	path := filepath.Join(dataDir, "flows.db")
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	if readOnly {
		dsn = "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)"
	} else if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if !readOnly {
		db.SetMaxOpenConns(1)
		if _, err := db.Exec(schema); err != nil {
			db.Close()
			return nil, fmt.Errorf("schema: %w", err)
		}
	}
	return db, nil
}

func insertBatch(db *sql.DB, rows []flowRow) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO flows (event_id, received_at, ts, window_start, window_end,
		peer_id, peer_key, type, direction, protocol, src_ip, dst_ip, src_port, dst_port, icmp_type, icmp_code,
		rule_id, src_resource, dst_resource, rx_packets, tx_packets, rx_bytes, tx_bytes, starts, ends, drops)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		res, err := stmt.Exec(r.EventID, r.ReceivedAt, r.TS, r.WindowStart, r.WindowEnd, r.PeerID, r.PeerKey,
			r.Type, r.Direction, r.Protocol, r.SrcIP, r.DstIP, r.SrcPort, r.DstPort, r.ICMPType, r.ICMPCode,
			nullIfEmpty(r.RuleID), nullIfEmpty(r.SrcResource), nullIfEmpty(r.DstResource),
			r.RxPackets, r.TxPackets, r.RxBytes, r.TxBytes, r.Starts, r.Ends, r.Drops)
		if err != nil {
			return 0, err
		}
		if c, _ := res.RowsAffected(); c > 0 {
			n++
		}
	}
	return n, tx.Commit()
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func deleteOlderThan(db *sql.DB, cutoff time.Time) (int64, error) {
	res, err := db.Exec(`DELETE FROM flows WHERE window_start < ?`, cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// icmpMode is the switch file <data>/icmp-until: "forever" or an RFC 3339 expiry.
type icmpMode struct {
	path    string
	mu      sync.Mutex
	checked time.Time
	on      bool
}

func (m *icmpMode) enabled(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Sub(m.checked) < 10*time.Second {
		return m.on
	}
	m.checked = now
	m.on = false
	b, err := os.ReadFile(m.path)
	if err != nil {
		return false
	}
	v := strings.TrimSpace(string(b))
	if v == "forever" {
		m.on = true
	} else if t, err := time.Parse(time.RFC3339, v); err == nil && now.Before(t) {
		m.on = true
	}
	return m.on
}
