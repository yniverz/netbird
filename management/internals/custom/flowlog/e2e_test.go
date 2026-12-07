package flowlog

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowclient "github.com/netbirdio/netbird/flow/client"
	flowproto "github.com/netbirdio/netbird/flow/proto"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	mgmtproto "github.com/netbirdio/netbird/shared/management/proto"
)

const (
	e2eAccount = "acc-e2e"
	e2eOwner   = "owner-e2e"
)

// e2eAccountData: two peers in group "reporting", one outside, a hidden proxy peer, a host
// resource, an owner user. Synthetic names and documentation/private ranges only.
func e2eAccountData() *types.Account {
	acc := &types.Account{
		Id: e2eAccount, CreatedAt: time.Now().UTC(), CreatedBy: e2eOwner, Domain: "example.com",
		Network: types.NewNetwork(), SetupKeys: map[string]*types.SetupKey{}, Routes: map[route.ID]*route.Route{},
		Peers: map[string]*nbpeer.Peer{}, Users: map[string]*types.User{}, Groups: map[string]*types.Group{},
		Settings: &types.Settings{PeerLoginExpiration: types.DefaultPeerLoginExpiration, Extra: &types.ExtraSettings{}},
	}
	owner := types.NewOwnerUser(e2eOwner, "owner@example.com", "Owner")
	owner.AccountID = e2eAccount
	acc.Users[e2eOwner] = owner
	add := func(id, name, addr, user string, proxy bool) {
		p := &nbpeer.Peer{ID: id, AccountID: e2eAccount, Key: id + "-key", Name: name, DNSLabel: name, IP: netip.MustParseAddr(addr),
			UserID: user, Status: &nbpeer.PeerStatus{}, Meta: nbpeer.PeerSystemMeta{OS: "linux", Core: "6.1"},
			Location: nbpeer.Location{ConnectionIP: net.ParseIP("203.0.113.9"), CountryCode: "DE", CityName: "Berlin"}}
		if proxy {
			p.ProxyMeta = nbpeer.ProxyMeta{Embedded: true, Cluster: "proxy.example.com"}
			p.Meta.NetworkAddresses = []nbpeer.NetworkAddress{{NetIP: netip.MustParsePrefix("192.168.10.4/24")}}
		}
		acc.Peers[id] = p
	}
	add("peer-laptop", "laptop", "100.64.0.10", e2eOwner, false)
	add("peer-router", "router", "100.64.0.20", "", false)
	add("peer-other", "other", "100.64.0.30", "", false)
	add("peer-proxy", "proxy-x", "100.64.0.4", "", true)
	acc.Groups["grp-reporting"] = &types.Group{ID: "grp-reporting", AccountID: e2eAccount, Name: "reporting", Peers: []string{"peer-laptop", "peer-router"}}
	if err := acc.AddAllGroup(false); err != nil {
		panic(err)
	}
	acc.Networks = []*networkTypes.Network{{ID: "net-1", AccountID: e2eAccount, Name: "site"}}
	acc.NetworkResources = []*resourceTypes.NetworkResource{{
		ID: "res-nas", PublicID: "pub-nas", NetworkID: "net-1", AccountID: e2eAccount, Name: "nas", Type: resourceTypes.Host,
		Prefix: netip.MustParsePrefix("192.168.10.5/32"), Enabled: true,
	}}
	return acc
}

func flowEvent(id byte, src, dst string, protocol uint32, dport uint32) *flowproto.FlowEvent {
	now := timestamppb.Now()
	f := &flowproto.FlowFields{
		FlowId: []byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, id}, Type: flowproto.Type_TYPE_UNKNOWN,
		Direction: flowproto.Direction_EGRESS, Protocol: protocol,
		SourceIp: net.ParseIP(src).To4(), DestIp: net.ParseIP(dst).To4(),
		RxBytes: 1000, TxBytes: 200, RxPackets: 3, TxPackets: 2, NumOfStarts: 1, NumOfEnds: 1,
	}
	if protocol == 1 {
		f.ConnectionInfo = &flowproto.FlowFields_IcmpInfo{IcmpInfo: &flowproto.ICMPInfo{IcmpType: 8}}
	} else {
		f.ConnectionInfo = &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{SourcePort: 50000, DestPort: dport}}
	}
	return &flowproto.FlowEvent{EventId: []byte{id, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, Timestamp: now,
		PublicKey: []byte("0123456789abcdef0123456789abcdef"), FlowFields: f, WindowStart: now, WindowEnd: now}
}

// TestEndToEnd: management's FlowConfig -> NetBird's own flow client -> FlowService -> flows.db -> REST API + SSE.
func TestEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, st.SaveAccount(ctx, e2eAccountData()))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	flowURL := "http://" + lis.Addr().String()

	env, err := ParseEnv(envFrom(map[string]string{"NB_FLOW_URL": flowURL, "NB_FLOW_GROUPS": "grp-reporting"}))
	require.NoError(t, err)
	gs, ok := st.(gormStore)
	require.True(t, ok)
	settings, err := NewSettingsManager(fakeInner{}, gs.GetDB(), env)
	require.NoError(t, err)
	setActive(settings)
	t.Cleanup(func() { setActive(nil) })

	svc, err := NewService(settings, Options{DataDir: t.TempDir(), Store: st, DNSDomain: "netbird.test"})
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	srv := grpc.NewServer()
	svc.RegisterGRPC(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	// The FlowConfig management would send in the sync response.
	configFor := func(peerID string) *mgmtproto.FlowConfig {
		extra, err := settings.GetExtraSettings(ctx, e2eAccount)
		require.NoError(t, err)
		groups, err := st.GetPeerGroupIDs(ctx, store.LockingStrengthNone, e2eAccount, peerID)
		require.NoError(t, err)
		return ApplyFlowConfig(peerID, groups, &mgmtproto.NetbirdConfig{}, extra).Flow
	}
	laptopCfg := configFor("peer-laptop")
	require.True(t, laptopCfg.Enabled)
	assert.Equal(t, flowURL, laptopCfg.Url)
	assert.False(t, configFor("peer-other").Enabled, "peer outside the reporting group")

	// HTTP API with an authenticated owner; responses go through the metrics middleware's wrapper.
	router := mux.NewRouter()
	apiRouter := router.PathPrefix("/api").Subrouter()
	RegisterEndpoints(apiRouter, svc, permissions.NewManager(st))
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = nbcontext.SetUserAuthInRequest(r, auth.UserAuth{AccountId: e2eAccount, UserId: e2eOwner})
		router.ServeHTTP(telemetry.WrapResponseWriter(w), r)
	}))
	t.Cleanup(httpSrv.Close)

	// Live stream first, so it sees the batch.
	streamReq, _ := http.NewRequestWithContext(ctx, "GET", httpSrv.URL+"/api/events/network-traffic/stream?protocol=6", nil)
	streamResp, err := http.DefaultClient.Do(streamReq)
	require.NoError(t, err)
	defer streamResp.Body.Close()
	require.Equal(t, 200, streamResp.StatusCode)
	require.Equal(t, "text/event-stream", streamResp.Header.Get("Content-Type"))
	liveCh := make(chan []api.NetworkTrafficEvent, 4)
	go func() {
		sc := bufio.NewScanner(streamResp.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var event string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: ") && event == "traffic":
				var evs []api.NetworkTrafficEvent
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &evs) == nil {
					liveCh <- evs
				}
			}
		}
	}()

	// Rejected streams: bad signature, valid signature for an unknown peer, peer outside the groups.
	p, s := settings.signer.token("peer-ghost", 60)
	op, os := settings.signer.token("peer-other", 60)
	for _, tc := range [][2]string{{laptopCfg.TokenPayload, "bad"}, {p, s}, {op, os}} {
		bad, err := flowclient.NewClient(flowURL, tc[0], tc[1], time.Second)
		require.NoError(t, err)
		assert.Error(t, bad.Send(flowEvent(99, "100.64.0.10", "192.168.10.5", 6, 1)), "stream must not become ready")
		_ = bad.Close()
	}

	c, err := flowclient.NewClient(laptopCfg.Url, laptopCfg.TokenPayload, laptopCfg.TokenSignature, laptopCfg.Interval.AsDuration())
	require.NoError(t, err)
	defer c.Close()
	var mu sync.Mutex
	acked := map[byte]bool{}
	go func() {
		_ = c.Receive(ctx, laptopCfg.Interval.AsDuration(), func(a *flowproto.FlowEventAck) error {
			mu.Lock()
			acked[a.EventId[0]] = true
			mu.Unlock()
			return nil
		})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for c.Send(flowEvent(1, "100.64.0.10", "192.168.10.5", 6, 445)) != nil { // laptop -> nas (resource by IP)
		require.True(t, time.Now().Before(deadline), "stream never became ready")
		time.Sleep(100 * time.Millisecond)
	}
	ev2 := flowEvent(2, "100.64.0.10", "100.64.0.4", 6, 443) // laptop -> proxy peer
	ev3 := flowEvent(3, "100.64.0.10", "100.64.0.20", 1, 0)  // ICMP while ICMP is off: dropped
	for _, e := range []*flowproto.FlowEvent{ev2, ev3, flowEvent(1, "100.64.0.10", "192.168.10.5", 6, 445)} { // + resend of 1
		require.NoError(t, c.Send(e))
	}
	// Switch ICMP on, then ICMP is stored.
	cur, _ := settings.Load(ctx, e2eAccount)
	cur.ICMPUntil = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	require.NoError(t, settings.Save(ctx, e2eAccount, cur))
	require.NoError(t, c.Send(flowEvent(4, "100.64.0.10", "100.64.0.20", 1, 0)))

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return acked[1] && acked[2] && acked[3] && acked[4]
	}, 15*time.Second, 100*time.Millisecond, "all events acknowledged")

	get := func(path string, out any) int {
		resp, err := http.Get(httpSrv.URL + path)
		require.NoError(t, err)
		defer resp.Body.Close()
		if out != nil {
			require.NoError(t, json.NewDecoder(resp.Body).Decode(out))
		}
		return resp.StatusCode
	}
	var list api.NetworkTrafficEventsResponse
	require.Equal(t, 200, get("/api/events/network-traffic?page=1&page_size=10", &list))
	require.Equal(t, 3, list.TotalRecords, "1 (resend deduped), 2, 4; 3 = ICMP while off")
	byDst := map[string]api.NetworkTrafficEvent{}
	for _, e := range list.Data {
		byDst[e.Destination.Name] = e
		assert.Equal(t, "peer-laptop", e.ReporterId)
		assert.Equal(t, "laptop", e.Source.Name)
		assert.Equal(t, "owner@example.com", e.User.Email)
		assert.Equal(t, "EGRESS", e.Direction)
	}
	nas := byDst["nas"]
	assert.Equal(t, "HOST_RESOURCE", nas.Destination.Type)
	assert.Equal(t, "res-nas", nas.Destination.Id)
	assert.Equal(t, "192.168.10.5:445", nas.Destination.Address)
	assert.Equal(t, 1000, nas.RxBytes)
	assert.Equal(t, "laptop.netbird.test", *nas.Source.DnsLabel)
	assert.Equal(t, "proxy proxy.example.com", byDst["proxy proxy.example.com"].Destination.Name)
	assert.Equal(t, "PEER", byDst["proxy proxy.example.com"].Destination.Type)
	assert.Equal(t, 1, byDst["router"].Protocol)

	require.Equal(t, 200, get("/api/events/network-traffic?destination_id=res-nas", &list))
	assert.Equal(t, 1, list.TotalRecords)
	require.Equal(t, 200, get("/api/events/network-traffic?search=proxy", &list))
	assert.Equal(t, 1, list.TotalRecords)
	assert.Equal(t, 400, get("/api/events/network-traffic?page_size=0", nil))

	// Live: the TCP events (stream filter protocol=6) arrived as one or more batches.
	var live []api.NetworkTrafficEvent
	timeout := time.After(10 * time.Second)
	for len(live) < 2 {
		select {
		case evs := <-liveCh:
			live = append(live, evs...)
		case <-timeout:
			t.Fatalf("live stream got %d events, want 2", len(live))
		}
	}
	for _, e := range live {
		assert.Equal(t, 6, e.Protocol)
	}

	var topo api.TopologyResponse
	require.Equal(t, 200, get("/api/topology", &topo))
	require.Len(t, topo.ProxyPeers, 1)
	assert.Equal(t, "peer-proxy", topo.ProxyPeers[0].Id)
	assert.Equal(t, "proxy.example.com", topo.ProxyPeers[0].Cluster)
	assert.Equal(t, []string{"192.168.10.4/24"}, topo.ProxyPeers[0].NetworkAddresses)
	assert.Equal(t, "203.0.113.9", topo.ProxyPeers[0].ConnectionIp)

	// Changing the interval changes the token, so clients rebuild their flow client.
	cur, _ = settings.Load(ctx, e2eAccount)
	cur.IntervalSeconds = 30
	require.NoError(t, settings.Save(ctx, e2eAccount, cur))
	newCfg := configFor("peer-laptop")
	assert.NotEqual(t, laptopCfg.TokenPayload, newCfg.TokenPayload)
	assert.Equal(t, 30*time.Second, newCfg.Interval.AsDuration())
}
