package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	flowclient "github.com/netbirdio/netbird/flow/client"
	"github.com/netbirdio/netbird/flow/proto"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func sign(secret, payload string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func event(id byte, protocol uint32, dstPort uint32) *proto.FlowEvent {
	now := timestamppb.Now()
	f := &proto.FlowFields{
		Type: proto.Type_TYPE_UNKNOWN, Direction: proto.Direction_INGRESS, Protocol: protocol,
		SourceIp: net.ParseIP("100.64.0.7").To4(), DestIp: net.ParseIP("192.168.100.5").To4(),
		RxBytes: 1000, TxBytes: 200, NumOfStarts: 3, NumOfEnds: 2,
	}
	if protocol == 1 {
		f.ConnectionInfo = &proto.FlowFields_IcmpInfo{IcmpInfo: &proto.ICMPInfo{IcmpType: 8}}
	} else {
		f.ConnectionInfo = &proto.FlowFields_PortInfo{PortInfo: &proto.PortInfo{SourcePort: 50000, DestPort: dstPort}}
	}
	return &proto.FlowEvent{EventId: []byte{id, 1, 2, 3}, Timestamp: now, PublicKey: []byte("0123456789abcdef0123456789abcdef"),
		FlowFields: f, WindowStart: now, WindowEnd: now}
}

func TestEndToEnd(t *testing.T) {
	const secret = "test-secret-0123456789"
	dir := t.TempDir()
	grpcAddr, httpAddr := freePort(t), freePort(t)
	cfg := config{listen: grpcAddr, httpAddr: httpAddr, apiToken: "api", secret: []byte(secret), dataDir: dir, retention: time.Hour}
	go func() {
		if err := serve(cfg); err != nil {
			t.Error(err)
		}
	}()
	time.Sleep(300 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Wrong signature: the stream never becomes ready.
	bad, err := flowclient.NewClient("http://"+grpcAddr, "peer1", "nope", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Send(event(9, 6, 22)); err == nil {
		t.Fatal("send before stream ready should fail")
	}
	bad.Close()

	c, err := flowclient.NewClient("http://"+grpcAddr, "peer1", sign(secret, "peer1"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var mu sync.Mutex
	acked := map[byte]bool{}
	go func() {
		_ = c.Receive(ctx, 10*time.Second, func(a *proto.FlowEventAck) error {
			mu.Lock()
			acked[a.EventId[0]] = true
			mu.Unlock()
			return nil
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for c.Send(event(0, 6, 1)) != nil {
		if time.Now().After(deadline) {
			t.Fatal("stream never became ready")
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, e := range []*proto.FlowEvent{event(1, 6, 22), event(2, 1, 0), event(1, 6, 22)} { // tcp, icmp (dropped), resend
		if err := c.Send(e); err != nil {
			t.Fatal(err)
		}
	}
	// The dropped ICMP event is acknowledged at once; wait for that before switching ICMP on,
	// otherwise the receiver may read the event only after the switch.
	for waited := time.Duration(0); ; waited += 50 * time.Millisecond {
		mu.Lock()
		done := acked[2]
		mu.Unlock()
		if done {
			break
		}
		if waited > 5*time.Second {
			t.Fatal("ICMP event 2 not acknowledged")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// ICMP on, then another ICMP event is stored.
	if err := icmpCommand(dir, []string{"on", "5m"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(11 * time.Second) // switch file is re-read every 10 s
	if err := c.Send(event(3, 1, 0)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(batchEvery + time.Second)

	mu.Lock()
	for _, id := range []byte{0, 1, 2, 3} {
		if !acked[id] {
			t.Errorf("event %d not acknowledged", id)
		}
	}
	mu.Unlock()

	get := func(path string, auth bool) (int, map[string]any) {
		req, _ := http.NewRequest("GET", "http://"+httpAddr+path, nil)
		if auth {
			req.Header.Set("Authorization", "Bearer api")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if code, _ := get("/api/flows", false); code != 401 {
		t.Errorf("no token: got %d", code)
	}
	_, flows := get("/api/flows?since=10m", true)
	rows := flows["rows"].([]any)
	if len(rows) != 3 { // events 0, 1 (resend deduped), 3; event 2 (icmp while off) dropped
		t.Fatalf("want 3 rows, got %d: %v", len(rows), rows)
	}
	first := rows[1].(map[string]any)
	if first["peer_id"] != "peer1" || first["dst_port"].(float64) != 22 || first["src_ip"] != "100.64.0.7" {
		t.Errorf("row: %v", first)
	}
	_, sum := get("/api/summary?since=10m", true)
	if len(sum["pairs"].([]any)) != 3 {
		t.Errorf("summary: %v", sum)
	}
	if _, err := os.Stat(filepath.Join(dir, "flows.db")); err != nil {
		t.Error(err)
	}
}
