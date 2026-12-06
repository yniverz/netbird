package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/flow/proto"
)

const (
	batchEvery = 3 * time.Second
	batchMax   = 2000
)

type pending struct {
	row flowRow
	ack chan<- []byte
}

type receiver struct {
	proto.UnimplementedFlowServiceServer
	secret []byte
	icmp   *icmpMode
	queue  chan pending
	live   *liveHub
}

func serve(c config) error {
	if len(c.secret) < 16 {
		return errors.New("FLOWRX_SECRET (or FLOWRX_SECRET_FILE) must be at least 16 characters, same as NB_FLOW_SECRET")
	}
	db, err := openStore(c.dataDir, false)
	if err != nil {
		return err
	}
	defer db.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	r := &receiver{
		secret: c.secret,
		icmp:   &icmpMode{path: filepath.Join(c.dataDir, "icmp-until")},
		queue:  make(chan pending, 10000),
		live:   newLiveHub(),
	}
	go r.writer(ctx, db)
	go retention(ctx, db, c.retention)

	lis, err := listen(c.listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", c.listen, err)
	}
	srv := grpc.NewServer(
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second, PermitWithoutStream: true}),
	)
	proto.RegisterFlowServiceServer(srv, r)
	go func() {
		<-ctx.Done()
		srv.GracefulStop()
	}()

	if c.httpAddr != "" {
		go func() {
			if err := serveHTTP(ctx, c.httpAddr, c.apiToken, c.dataDir, db, r.live); err != nil {
				log.Printf("http api: %v", err)
				stop()
			}
		}()
	}
	log.Printf("flowrx listening on %s (http %q, data %s, retention %s)", c.listen, c.httpAddr, c.dataDir, c.retention)
	return srv.Serve(lis)
}

// authenticate checks "Bearer <signature>.<payload>" against the shared secret
// and returns the payload (the NetBird peer ID).
func (r *receiver) authenticate(ctx context.Context) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return "", status.Error(codes.Unauthenticated, "missing token")
	}
	tok, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok {
		return "", status.Error(codes.Unauthenticated, "bad token")
	}
	sig, payload, ok := strings.Cut(tok, ".")
	if !ok || payload == "" {
		return "", status.Error(codes.Unauthenticated, "bad token")
	}
	mac := hmac.New(sha256.New, r.secret)
	mac.Write([]byte(payload))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return "", status.Error(codes.Unauthenticated, "bad token")
	}
	return payload, nil
}

func (r *receiver) Events(stream proto.FlowService_EventsServer) error {
	ctx := stream.Context()
	peerID, err := r.authenticate(ctx)
	if err != nil {
		return err
	}

	// Clients wait for a header before they consider the stream ready.
	if err := stream.SendHeader(metadata.Pairs("x-flow-receiver", "flowrx")); err != nil {
		return err
	}
	acks := make(chan []byte, 4096)
	var sendMu sync.Mutex
	send := func(a *proto.FlowEventAck) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(a)
	}
	if err := send(&proto.FlowEventAck{IsInitiator: true}); err != nil {
		return err
	}

	errc := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case id := <-acks:
				if err := send(&proto.FlowEventAck{EventId: id}); err != nil {
					errc <- err
					return
				}
			}
		}
	}()

	for {
		ev, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case err := <-errc:
			return err
		default:
		}
		if ev.GetIsInitiator() || len(ev.GetEventId()) == 0 {
			continue
		}
		row, ok := toRow(ev, peerID)
		if !ok || (isICMP(row.Protocol) && !r.icmp.enabled(time.Now())) {
			// Not stored, but acknowledged so the client stops resending it.
			acks <- ev.GetEventId()
			continue
		}
		select {
		case r.queue <- pending{row: row, ack: acks}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func isICMP(p int) bool { return p == 1 || p == 58 }

func toRow(ev *proto.FlowEvent, peerID string) (flowRow, bool) {
	f := ev.GetFlowFields()
	if f == nil {
		return flowRow{}, false
	}
	src, ok1 := netip.AddrFromSlice(f.GetSourceIp())
	dst, ok2 := netip.AddrFromSlice(f.GetDestIp())
	if !ok1 || !ok2 {
		return flowRow{}, false
	}
	r := flowRow{
		EventID:     ev.GetEventId(),
		ReceivedAt:  time.Now().UnixMilli(),
		TS:          ev.GetTimestamp().AsTime().UnixMilli(),
		WindowStart: ev.GetWindowStart().AsTime().UnixMilli(),
		WindowEnd:   ev.GetWindowEnd().AsTime().UnixMilli(),
		PeerID:      peerID,
		PeerKey:     base64.StdEncoding.EncodeToString(ev.GetPublicKey()),
		Type:        int(f.GetType()),
		Direction:   int(f.GetDirection()),
		Protocol:    int(f.GetProtocol()),
		SrcIP:       src.Unmap().String(),
		DstIP:       dst.Unmap().String(),
		RuleID:      string(f.GetRuleId()),
		SrcResource: string(f.GetSourceResourceId()),
		DstResource: string(f.GetDestResourceId()),
		RxPackets:   f.GetRxPackets(),
		TxPackets:   f.GetTxPackets(),
		RxBytes:     f.GetRxBytes(),
		TxBytes:     f.GetTxBytes(),
		Starts:      f.GetNumOfStarts(),
		Ends:        f.GetNumOfEnds(),
		Drops:       f.GetNumOfDrops(),
	}
	if ev.GetWindowStart() == nil {
		r.WindowStart = r.TS
		r.WindowEnd = r.TS
	}
	if p := f.GetPortInfo(); p != nil {
		sp, dp := int(p.GetSourcePort()), int(p.GetDestPort())
		r.SrcPort, r.DstPort = &sp, &dp
	}
	if i := f.GetIcmpInfo(); i != nil {
		t, c := int(i.GetIcmpType()), int(i.GetIcmpCode())
		r.ICMPType, r.ICMPCode = &t, &c
	}
	return r, true
}

// writer commits queued rows in batches and acknowledges them only after the commit.
func (r *receiver) writer(ctx context.Context, db *sql.DB) {
	tick := time.NewTicker(batchEvery)
	defer tick.Stop()
	var batch []pending
	flush := func() {
		if len(batch) == 0 {
			return
		}
		rows := make([]flowRow, len(batch))
		for i, p := range batch {
			rows[i] = p.row
		}
		if _, err := insertBatch(db, rows); err != nil {
			log.Printf("store %d rows: %v (not acknowledged, clients will resend)", len(rows), err)
			batch = batch[:0]
			return
		}
		for _, p := range batch {
			select {
			case p.ack <- p.row.EventID:
			default: // stream gone or backed up: the client resends, INSERT OR IGNORE dedupes
			}
		}
		r.live.publish(rows)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case p := <-r.queue:
			batch = append(batch, p)
			if len(batch) >= batchMax {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

func retention(ctx context.Context, db *sql.DB, keep time.Duration) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := deleteOlderThan(db, time.Now().Add(-keep)); err != nil {
			log.Printf("retention: %v", err)
		} else if n > 0 {
			log.Printf("retention: deleted %d rows older than %s", n, keep)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func listen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: freebind}
	return lc.Listen(context.Background(), "tcp", addr)
}

func icmpCommand(dataDir string, args []string) error {
	path := filepath.Join(dataDir, "icmp-until")
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "on":
		val := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		if len(args) > 1 {
			if args[1] == "forever" {
				val = "forever"
			} else {
				d, err := time.ParseDuration(args[1])
				if err != nil || d <= 0 {
					return fmt.Errorf("duration %q: use e.g. 30m, 2h or forever", args[1])
				}
				val = time.Now().Add(d).UTC().Format(time.RFC3339)
			}
		}
		if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Println("ICMP flows are stored until", val, "(takes effect within 10 s)")
	case "off":
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Println("ICMP flows are dropped (takes effect within 10 s)")
	case "status":
		m := &icmpMode{path: path}
		if m.enabled(time.Now()) {
			b, _ := os.ReadFile(path)
			fmt.Println("ICMP flows: stored until", strings.TrimSpace(string(b)))
		} else {
			fmt.Println("ICMP flows: dropped")
		}
	default:
		return fmt.Errorf("icmp on [duration|forever] | off | status")
	}
	return nil
}
