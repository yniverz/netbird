package flowlog

import (
	"context"
	"net/netip"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	batchEvery     = 2 * time.Second
	batchMax       = 2000
	queueSize      = 20000
	peerRecheck    = time.Minute
	icmpProtocol   = 1
	icmpv6Protocol = 58
)

// receiver implements flow.FlowService on management's gRPC server.
type receiver struct {
	proto.UnimplementedFlowServiceServer
	settings *SettingsManager
	store    store.Store
	flows    *Store
	hub      *hub
	queue    chan pending
}

type pending struct {
	row Row
	ack chan<- []byte
}

func newReceiver(settings *SettingsManager, st store.Store, flows *Store, h *hub) *receiver {
	return &receiver{settings: settings, store: st, flows: flows, hub: h, queue: make(chan pending, queueSize)}
}

// peerInfo is what a stream knows about its reporting peer.
type peerInfo struct {
	id        string
	accountID string
	ips       map[netip.Addr]struct{}
}

// lookupPeer checks that the peer exists and may report, and returns its addresses.
func (r *receiver) lookupPeer(ctx context.Context, peerID string) (*peerInfo, error) {
	accountID, err := r.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
	if err != nil || accountID == "" {
		return nil, status.Error(codes.Unauthenticated, "unknown peer")
	}
	p, err := r.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil || p == nil {
		return nil, status.Error(codes.Unauthenticated, "unknown peer")
	}
	s, err := r.settings.Load(ctx, accountID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "settings unavailable")
	}
	groups, err := r.store.GetPeerGroupIDs(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "groups unavailable")
	}
	if !s.PeerSelected(groups) {
		return nil, status.Error(codes.PermissionDenied, "flow logging is not enabled for this peer")
	}
	info := &peerInfo{id: peerID, accountID: accountID, ips: map[netip.Addr]struct{}{}}
	if p.IP.IsValid() {
		info.ips[p.IP.Unmap()] = struct{}{}
	}
	if p.IPv6.IsValid() {
		info.ips[p.IPv6] = struct{}{}
	}
	return info, nil
}

func (r *receiver) authenticate(ctx context.Context) (*peerInfo, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing token")
	}
	peerID, err := r.settings.signer.verify(vals[0])
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid token")
	}
	return r.lookupPeer(ctx, peerID)
}

// Events receives a peer's flow events. Every event is acknowledged once it is stored (or
// deliberately dropped, like ICMP while it is off), so the client stops resending it.
func (r *receiver) Events(stream proto.FlowService_EventsServer) error {
	ctx := stream.Context()
	peer, err := r.authenticate(ctx)
	if err != nil {
		return err
	}
	// Clients consider the stream ready once they got a header and the initiator ack.
	if err := stream.SendHeader(metadata.Pairs("x-flow-receiver", "netbird-management")); err != nil {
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
					select {
					case errc <- err:
					default:
					}
					return
				}
			}
		}
	}()

	checked := time.Now()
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
		if time.Since(checked) > peerRecheck {
			// The peer may have been deleted or left the groups since the stream opened.
			fresh, err := r.lookupPeer(ctx, peer.id)
			if err != nil {
				return err
			}
			peer, checked = fresh, time.Now()
		}
		row, ok := toRow(ev, peer)
		if ok && isICMP(row.Protocol) {
			s, err := r.settings.Load(ctx, peer.accountID)
			ok = err == nil && s.ICMPStored(time.Now())
		}
		if !ok {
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

func isICMP(p int) bool { return p == icmpProtocol || p == icmpv6Protocol }

func toRow(ev *proto.FlowEvent, peer *peerInfo) (Row, bool) {
	f := ev.GetFlowFields()
	if f == nil {
		return Row{}, false
	}
	src, ok1 := netip.AddrFromSlice(f.GetSourceIp())
	dst, ok2 := netip.AddrFromSlice(f.GetDestIp())
	if !ok1 || !ok2 {
		return Row{}, false
	}
	src, dst = src.Unmap(), dst.Unmap()
	_, srcOwn := peer.ips[src]
	_, dstOwn := peer.ips[dst]
	now := time.Now().UnixMilli()
	r := Row{
		EventID:     ev.GetEventId(),
		AccountID:   peer.accountID,
		ReceivedAt:  now,
		TS:          now,
		PeerID:      peer.id,
		FlowID:      f.GetFlowId(),
		Type:        int(f.GetType()),
		Direction:   int(f.GetDirection()),
		Protocol:    int(f.GetProtocol()),
		SrcIP:       src.String(),
		DstIP:       dst.String(),
		RuleID:      string(f.GetRuleId()),
		SrcResource: string(f.GetSourceResourceId()),
		DstResource: string(f.GetDestResourceId()),
		Routed:      !srcOwn && !dstOwn,
		RxPackets:   f.GetRxPackets(),
		TxPackets:   f.GetTxPackets(),
		RxBytes:     f.GetRxBytes(),
		TxBytes:     f.GetTxBytes(),
		Starts:      f.GetNumOfStarts(),
		Ends:        f.GetNumOfEnds(),
		Drops:       f.GetNumOfDrops(),
	}
	if ts := ev.GetTimestamp(); ts != nil {
		r.TS = ts.AsTime().UnixMilli()
	}
	r.WindowStart, r.WindowEnd = r.TS, r.TS
	if ws := ev.GetWindowStart(); ws != nil {
		r.WindowStart = ws.AsTime().UnixMilli()
	}
	if we := ev.GetWindowEnd(); we != nil {
		r.WindowEnd = we.AsTime().UnixMilli()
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
func (r *receiver) writer(ctx context.Context) {
	tick := time.NewTicker(batchEvery)
	defer tick.Stop()
	var batch []pending
	flush := func() {
		if len(batch) == 0 {
			return
		}
		rows := make([]Row, len(batch))
		for i, p := range batch {
			rows[i] = p.row
		}
		stored, err := r.flows.InsertBatch(context.Background(), rows)
		if err != nil {
			log.Errorf("flow logging: store %d events: %v (not acknowledged, clients resend)", len(rows), err)
			batch = batch[:0]
			return
		}
		for _, p := range batch {
			select {
			case p.ack <- p.row.EventID:
			default: // stream gone or backed up: the client resends, the event ID dedupes
			}
		}
		r.hub.publish(stored)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			// Drain what is queued, then stop.
			for {
				select {
				case p := <-r.queue:
					batch = append(batch, p)
				default:
					flush()
					return
				}
			}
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
