package flowlog

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3" // SQLite driver (already used by the main store)
)

// Store is flows.db: SQLite in the data directory next to store.db and access_logs.db,
// WAL mode, one writer. Rows are written in batches by the receiver.
type Store struct {
	db *sql.DB
}

// FlowsFileEnv overrides the file name/path of the flow database (relative = in the data directory).
const FlowsFileEnv = "NB_FLOW_SQLITE_FILE"

const flowsSchema = `
CREATE TABLE IF NOT EXISTS flows (
	id           INTEGER PRIMARY KEY,
	event_id     BLOB NOT NULL UNIQUE,
	account_id   TEXT NOT NULL,
	received_at  INTEGER NOT NULL,  -- unix ms
	ts           INTEGER NOT NULL,  -- event time, unix ms
	window_start INTEGER NOT NULL,
	window_end   INTEGER NOT NULL,
	peer_id      TEXT NOT NULL,     -- reporting peer
	flow_id      BLOB,
	type         INTEGER NOT NULL,  -- 0 unknown/aggregated, 1 start, 2 end, 3 drop
	direction    INTEGER NOT NULL,  -- 0 unknown, 1 ingress, 2 egress (seen from the reporter)
	protocol     INTEGER NOT NULL,
	src_ip       TEXT NOT NULL,
	dst_ip       TEXT NOT NULL,
	src_n        INTEGER,           -- IPv4 as a number (range filters), NULL for IPv6
	dst_n        INTEGER,
	src_port     INTEGER,
	dst_port     INTEGER,
	icmp_type    INTEGER,
	icmp_code    INTEGER,
	rule_id      TEXT,
	src_resource TEXT,              -- network resource public ID (as the client knows it)
	dst_resource TEXT,
	routed       INTEGER NOT NULL,  -- 1 when neither end is the reporter's own address
	rx_packets   INTEGER NOT NULL,
	tx_packets   INTEGER NOT NULL,
	rx_bytes     INTEGER NOT NULL,
	tx_bytes     INTEGER NOT NULL,
	starts       INTEGER NOT NULL,
	ends         INTEGER NOT NULL,
	drops        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_account_ts ON flows(account_id, ts);
CREATE INDEX IF NOT EXISTS flows_peer_ts ON flows(peer_id, ts);
CREATE INDEX IF NOT EXISTS flows_src ON flows(src_ip);
CREATE INDEX IF NOT EXISTS flows_dst ON flows(dst_ip);

CREATE TABLE IF NOT EXISTS flows_hourly (
	account_id   TEXT NOT NULL,
	hour         INTEGER NOT NULL,  -- unix ms of the hour start
	peer_id      TEXT NOT NULL,
	direction    INTEGER NOT NULL,
	protocol     INTEGER NOT NULL,
	src_ip       TEXT NOT NULL,
	dst_ip       TEXT NOT NULL,
	dst_port     INTEGER NOT NULL,  -- -1 without port
	src_resource TEXT NOT NULL,
	dst_resource TEXT NOT NULL,
	routed       INTEGER NOT NULL,
	events       INTEGER NOT NULL,
	rx_packets   INTEGER NOT NULL,
	tx_packets   INTEGER NOT NULL,
	rx_bytes     INTEGER NOT NULL,
	tx_bytes     INTEGER NOT NULL,
	starts       INTEGER NOT NULL,
	ends         INTEGER NOT NULL,
	drops        INTEGER NOT NULL,
	PRIMARY KEY (account_id, hour, peer_id, direction, protocol, src_ip, dst_ip, dst_port, src_resource, dst_resource)
);

CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Row is one stored flow event.
type Row struct {
	ID          int64
	EventID     []byte
	AccountID   string
	ReceivedAt  int64
	TS          int64
	WindowStart int64
	WindowEnd   int64
	PeerID      string
	FlowID      []byte
	Type        int
	Direction   int
	Protocol    int
	SrcIP       string
	DstIP       string
	SrcPort     *int
	DstPort     *int
	ICMPType    *int
	ICMPCode    *int
	RuleID      string
	SrcResource string
	DstResource string
	Routed      bool
	RxPackets   uint64
	TxPackets   uint64
	RxBytes     uint64
	TxBytes     uint64
	Starts      uint64
	Ends        uint64
	Drops       uint64
}

const rowColumns = `id, event_id, account_id, received_at, ts, window_start, window_end, peer_id, flow_id, type, direction,
	protocol, src_ip, dst_ip, src_port, dst_port, icmp_type, icmp_code, coalesce(rule_id,''), coalesce(src_resource,''),
	coalesce(dst_resource,''), routed, rx_packets, tx_packets, rx_bytes, tx_bytes, starts, ends, drops`

func scanRow(s interface{ Scan(...any) error }) (Row, error) {
	var r Row
	var routed int
	err := s.Scan(&r.ID, &r.EventID, &r.AccountID, &r.ReceivedAt, &r.TS, &r.WindowStart, &r.WindowEnd, &r.PeerID,
		&r.FlowID, &r.Type, &r.Direction, &r.Protocol, &r.SrcIP, &r.DstIP, &r.SrcPort, &r.DstPort, &r.ICMPType,
		&r.ICMPCode, &r.RuleID, &r.SrcResource, &r.DstResource, &routed, &r.RxPackets, &r.TxPackets, &r.RxBytes,
		&r.TxBytes, &r.Starts, &r.Ends, &r.Drops)
	r.Routed = routed != 0
	return r, err
}

// OpenStore opens (and creates) flows.db in dataDir.
func OpenStore(dataDir string) (*Store, error) {
	file := "flows.db"
	if v := strings.TrimSpace(os.Getenv(FlowsFileEnv)); v != "" {
		file = v
	}
	path := file
	if !filepath.IsAbs(path) {
		path = filepath.Join(dataDir, file)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=10000&_journal_mode=WAL&_synchronous=NORMAL")
	if err != nil {
		return nil, err
	}
	// One connection: SQLite has one writer anyway, and reads are short.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(flowsSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("flows.db schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// v4num returns an IPv4 address as a number, nil for IPv6.
func v4num(ip string) any {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Unmap().Is4() {
		return nil
	}
	b := a.Unmap().As4()
	return int64(binary.BigEndian.Uint32(b[:]))
}

// InsertBatch stores rows; already stored event IDs are ignored. Returns the stored rows.
func (s *Store) InsertBatch(ctx context.Context, rows []Row) ([]Row, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO flows (event_id, account_id, received_at, ts,
		window_start, window_end, peer_id, flow_id, type, direction, protocol, src_ip, dst_ip, src_n, dst_n, src_port,
		dst_port, icmp_type, icmp_code, rule_id, src_resource, dst_resource, routed, rx_packets, tx_packets, rx_bytes,
		tx_bytes, starts, ends, drops) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stored := make([]Row, 0, len(rows))
	for _, r := range rows {
		routed := 0
		if r.Routed {
			routed = 1
		}
		res, err := stmt.ExecContext(ctx, r.EventID, r.AccountID, r.ReceivedAt, r.TS, r.WindowStart, r.WindowEnd,
			r.PeerID, r.FlowID, r.Type, r.Direction, r.Protocol, r.SrcIP, r.DstIP, v4num(r.SrcIP), v4num(r.DstIP),
			r.SrcPort, r.DstPort, r.ICMPType, r.ICMPCode, nullIfEmpty(r.RuleID), nullIfEmpty(r.SrcResource),
			nullIfEmpty(r.DstResource), routed, r.RxPackets, r.TxPackets, r.RxBytes, r.TxBytes, r.Starts, r.Ends, r.Drops)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			id, _ := res.LastInsertId()
			r.ID = id
			stored = append(stored, r)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return stored, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Query returns rows matching where (with args), newest first, and the total count.
func (s *Store) Query(ctx context.Context, where string, args []any, limit, offset int) ([]Row, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM flows WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count flows: %w", err)
	}
	q := `SELECT ` + rowColumns + ` FROM flows WHERE ` + where + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	rs, err := s.db.QueryContext(ctx, q, append(append([]any{}, args...), limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("query flows: %w", err)
	}
	defer rs.Close()
	var out []Row
	for rs.Next() {
		r, err := scanRow(rs)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rs.Err()
}

// DeleteOlderThan removes an account's rows older than cutoff.
func (s *Store) DeleteOlderThan(ctx context.Context, accountID string, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM flows WHERE account_id = ? AND ts < ?`, accountID, cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteRollupOlderThan removes an account's hourly summaries older than cutoff.
func (s *Store) DeleteRollupOlderThan(ctx context.Context, accountID string, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM flows_hourly WHERE account_id = ? AND hour < ?`, accountID, cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Accounts lists the accounts with stored rows or summaries.
func (s *Store) Accounts(ctx context.Context) ([]string, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT DISTINCT account_id FROM flows UNION SELECT DISTINCT account_id FROM flows_hourly`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var a string
		if err := rs.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

func (s *Store) meta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) setMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

const hourMs = int64(time.Hour / time.Millisecond)

// Rollup (re)computes the hourly summaries of every finished hour since the last run. The
// last two rolled hours are recomputed, so events that arrive late (clients resend after an
// outage) are counted. grace keeps hours open that ended less than grace ago.
func (s *Store) Rollup(ctx context.Context, now time.Time, grace time.Duration) (int, error) {
	last, err := s.meta(ctx, "rollup_done_until")
	if err != nil {
		return 0, err
	}
	var from int64
	if last != "" {
		if _, err := fmt.Sscan(last, &from); err != nil {
			from = 0
		}
		from -= 2 * hourMs
	}
	if from <= 0 {
		var minTS sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT min(ts) FROM flows`).Scan(&minTS); err != nil {
			return 0, err
		}
		if !minTS.Valid {
			return 0, nil
		}
		from = minTS.Int64
	}
	from -= from % hourMs
	until := now.Add(-grace).UnixMilli()
	until -= until % hourMs // end of the last finished hour
	if until <= from {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `DELETE FROM flows_hourly WHERE hour >= ? AND hour < ?`, from, until); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO flows_hourly (account_id, hour, peer_id, direction, protocol, src_ip,
		dst_ip, dst_port, src_resource, dst_resource, routed, events, rx_packets, tx_packets, rx_bytes, tx_bytes, starts,
		ends, drops)
		SELECT account_id, ts - (ts % ?), peer_id, direction, protocol, src_ip, dst_ip, coalesce(dst_port, -1),
			coalesce(src_resource, ''), coalesce(dst_resource, ''), max(routed), count(*), sum(rx_packets),
			sum(tx_packets), sum(rx_bytes), sum(tx_bytes), sum(starts), sum(ends), sum(drops)
		FROM flows WHERE ts >= ? AND ts < ?
		GROUP BY account_id, ts - (ts % ?), peer_id, direction, protocol, src_ip, dst_ip, coalesce(dst_port, -1),
			coalesce(src_resource, ''), coalesce(dst_resource, '')`, hourMs, from, until, hourMs)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('rollup_done_until', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmt.Sprint(until)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
