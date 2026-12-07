package flowlog

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }
func intp(n int) *int        { return &n }

// testSnapshot: laptop (user u1) and a router in 100.64.0.0/16, a hidden proxy peer, a host
// resource and two nested subnet resources, an exit-node route, a policy.
func testSnapshot() *snapshot {
	laptop := &nbpeer.Peer{ID: "laptop", Name: "laptop", DNSLabel: "laptop", IP: ip("100.64.0.10"), UserID: "u1",
		Meta: nbpeer.PeerSystemMeta{OS: "darwin", OSVersion: "15.1"}, Location: nbpeer.Location{CountryCode: "DE", CityName: "Berlin"}}
	router := &nbpeer.Peer{ID: "router", Name: "router", DNSLabel: "router", IP: ip("100.64.0.20"), IPv6: ip("fd00::20")}
	proxy := &nbpeer.Peer{ID: "proxy1", Name: "proxy-abc", IP: ip("100.64.0.4"), ProxyMeta: nbpeer.ProxyMeta{Embedded: true, Cluster: "proxy.example.com"}}
	host := &resourceTypes.NetworkResource{ID: "res-host", PublicID: "pub-host", Name: "nas", Type: resourceTypes.Host, Prefix: netip.MustParsePrefix("192.168.1.5/32")}
	lan := &resourceTypes.NetworkResource{ID: "res-lan", PublicID: "pub-lan", Name: "lan", Type: resourceTypes.Subnet, Prefix: netip.MustParsePrefix("192.168.0.0/16")}
	servers := &resourceTypes.NetworkResource{ID: "res-servers", PublicID: "pub-servers", Name: "servers", Type: resourceTypes.Subnet, Prefix: netip.MustParsePrefix("192.168.1.0/24")}
	dom := &resourceTypes.NetworkResource{ID: "res-dom", PublicID: "pub-dom", Name: "wiki", Type: resourceTypes.Domain, Domain: "wiki.example.com"}
	s := &snapshot{
		accountID: "acc", dnsDomain: "netbird.test",
		peers:     map[string]*nbpeer.Peer{"laptop": laptop, "router": router, "proxy1": proxy},
		peerByIP:  map[netip.Addr]*nbpeer.Peer{laptop.IP: laptop, router.IP: router, router.IPv6: router, proxy.IP: proxy},
		resByPub:  map[string]*resourceTypes.NetworkResource{"pub-host": host, "pub-lan": lan, "pub-servers": servers, "pub-dom": dom},
		resByID:   map[string]*resourceTypes.NetworkResource{"res-host": host, "res-lan": lan, "res-servers": servers, "res-dom": dom},
		hostRes:   map[netip.Addr]*resourceTypes.NetworkResource{ip("192.168.1.5"): host},
		subnetRes: []*resourceTypes.NetworkResource{servers, lan},
		routes:    []*route.Route{{ID: "r1", NetID: "Exit Node (router)", Network: netip.MustParsePrefix("0.0.0.0/0"), Peer: "router", Enabled: true}},
		policies:  map[string]*types.Policy{"pol1": {ID: "pol1", Name: "laptop-to-lan"}},
		users:     map[string]userInfo{"u1": {ID: "u1", Email: "alice@example.com", Name: "Alice"}},
	}
	return s
}

func row(id byte, peer, src, dst string, dport int, proto int) Row {
	now := time.Now().UnixMilli()
	r := Row{EventID: []byte{id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, AccountID: "acc", ReceivedAt: now, TS: now,
		WindowStart: now - 60000, WindowEnd: now, PeerID: peer, Direction: 2, Protocol: proto, SrcIP: src, DstIP: dst,
		RxBytes: 100, TxBytes: 50, Starts: 1}
	if proto != 1 {
		r.SrcPort, r.DstPort = intp(50000), intp(dport)
	} else {
		r.ICMPType, r.ICMPCode = intp(8), intp(0)
	}
	return r
}

func TestEnrichEvent(t *testing.T) {
	s := testSnapshot()
	e := newEnricher(nil, nil, nil, "")

	r := row(1, "laptop", "100.64.0.10", "192.168.1.5", 445, 6)
	r.DstResource = "pub-host"
	r.RuleID = "pol1"
	ev := e.event(s, r)
	assert.Equal(t, "PEER", ev.Source.Type)
	assert.Equal(t, "laptop", ev.Source.Id)
	assert.Equal(t, "100.64.0.10:50000", ev.Source.Address)
	assert.Equal(t, "darwin 15.1", *ev.Source.Os)
	assert.Equal(t, "laptop.netbird.test", *ev.Source.DnsLabel)
	assert.Equal(t, "DE", ev.Source.GeoLocation.CountryCode)
	assert.Equal(t, "HOST_RESOURCE", ev.Destination.Type)
	assert.Equal(t, "res-host", ev.Destination.Id, "API id, not the public id")
	assert.Equal(t, "nas", ev.Destination.Name)
	assert.Nil(t, ev.Destination.Os)
	assert.Equal(t, "laptop-to-lan", ev.Policy.Name)
	assert.Equal(t, "alice@example.com", ev.User.Email)
	assert.Equal(t, "EGRESS", ev.Direction)
	assert.Equal(t, "TYPE_UNKNOWN", ev.Events[0].Type)
	assert.Len(t, ev.FlowId, 36)

	// Routed (kernel router, no resource IDs): narrowest subnet wins, user from the source peer.
	r = row(2, "router", "100.64.0.10", "192.168.1.77", 22, 6)
	ev = e.event(s, r)
	assert.Equal(t, "SUBNET_RESOURCE", ev.Destination.Type)
	assert.Equal(t, "res-servers", ev.Destination.Id)
	assert.Equal(t, "u1", ev.User.Id)

	// Exit node traffic, proxy peer, IPv6, ICMP, unknown policy ID.
	r = row(3, "router", "100.64.0.4", "198.51.100.7", 443, 6)
	r.RuleID = "synthetic-policy"
	ev = e.event(s, r)
	assert.Equal(t, "proxy proxy.example.com", ev.Source.Name)
	assert.Equal(t, "PEER", ev.Source.Type)
	assert.Equal(t, "ROUTE", ev.Destination.Type)
	assert.Equal(t, "Exit Node (router)", ev.Destination.Name)
	assert.Equal(t, "synthetic-policy", ev.Policy.Id)
	assert.Empty(t, ev.Policy.Name)

	r = row(4, "router", "fd00::20", "fd00::99", 0, 1)
	ev = e.event(s, r)
	assert.Equal(t, "fd00::20", ev.Source.Address)
	assert.Equal(t, "UNKNOWN", ev.Destination.Type)
	assert.Equal(t, 8, ev.Icmp.Type)

	r = row(5, "laptop", "100.64.0.10", "10.9.9.9", 443, 6)
	r.DstResource = "pub-dom"
	ev = e.event(s, r)
	assert.Equal(t, "DOMAIN_RESOURCE", ev.Destination.Type)
	assert.Equal(t, "wiki.example.com", *ev.Destination.DnsLabel)
	assert.Equal(t, "[fd00::1]:80", address("fd00::1", intp(80)))
}

func storeRows(t *testing.T, st *Store, rows ...Row) {
	t.Helper()
	_, err := st.InsertBatch(context.Background(), rows)
	require.NoError(t, err)
}

func TestStoreAndFilters(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(t.TempDir())
	require.NoError(t, err)
	defer st.Close()
	s := testSnapshot()

	r1 := row(1, "laptop", "100.64.0.10", "192.168.1.5", 445, 6)
	r1.DstResource = "pub-host"
	r2 := row(2, "router", "100.64.0.10", "192.168.7.7", 22, 6)
	r2.Routed = true
	r2.Direction = 1
	r3 := row(3, "router", "100.64.0.4", "198.51.100.7", 443, 6)
	r3.Routed = true
	r3.Drops, r3.Starts = 2, 0
	r4 := row(4, "laptop", "100.64.0.10", "100.64.0.20", 0, 1)
	r4.TS -= 3600_000
	other := row(5, "x", "1.1.1.1", "2.2.2.2", 1, 6)
	other.AccountID = "other"
	stored, err := st.InsertBatch(ctx, []Row{r1, r2, r3, r4, other, r1})
	require.NoError(t, err)
	assert.Len(t, stored, 5, "duplicate event ID ignored")

	cases := map[string]struct {
		url  string
		want []byte // event ID first bytes, newest first
	}{
		"all":            {"/x", []byte{3, 2, 1, 4}},
		"reporter":       {"/x?reporter_id=laptop", []byte{1, 4}},
		"routed":         {"/x?connection_type=ROUTED", []byte{3, 2}},
		"p2p":            {"/x?connection_type=P2P", []byte{1, 4}},
		"protocol":       {"/x?protocol=1", []byte{4}},
		"direction":      {"/x?direction=INGRESS", []byte{2}},
		"drops":          {"/x?type=TYPE_DROP", []byte{3}},
		"starts":         {"/x?type=TYPE_START", []byte{2, 1, 4}},
		"source peer":    {"/x?source_id=laptop", []byte{2, 1, 4}},
		"dest host res":  {"/x?destination_id=res-host", []byte{1}},
		"dest subnet":    {"/x?destination_id=res-lan", []byte{2, 1}},
		"dest unknown":   {"/x?destination_id=nope", nil},
		"user":           {"/x?user_id=u1", []byte{2, 1, 4}},
		"search name":    {"/x?search=NAS", []byte{1}},
		"search email":   {"/x?search=alice", []byte{2, 1, 4}},
		"search ip":      {"/x?search=198.51", []byte{3}},
		"search port":    {"/x?search=22", []byte{2}},
		"search proxy":   {"/x?search=proxy.example", []byte{3}},
		"dates":          {"/x?start_date=" + time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339), []byte{3, 2, 1}},
		"page 2 of size": {"/x?page=2&page_size=3", []byte{4}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			q, err := parseQuery(httptest.NewRequest("GET", c.url, nil), true)
			require.NoError(t, err)
			f := s.newFilter(q)
			where, args := f.sql()
			rows, total, err := st.Query(ctx, where, args, q.pageSize, (q.page-1)*q.pageSize)
			require.NoError(t, err)
			var got []byte
			for _, r := range rows {
				got = append(got, r.EventID[0])
			}
			assert.Equal(t, c.want, got, f.String())
			if q.page == 1 {
				assert.Equal(t, len(c.want), total)
			}
			// The in-memory predicate (live stream) agrees with SQL, apart from dates and paging.
			if q.start == nil && q.page == 1 {
				var mem []byte
				for _, r := range []Row{r3, r2, r1, r4, other} {
					if f.match(r) {
						mem = append(mem, r.EventID[0])
					}
				}
				assert.Equal(t, c.want, mem, "match() differs from sql()")
			}
		})
	}

	for _, bad := range []string{"/x?page=0", "/x?page_size=50001", "/x?type=X", "/x?direction=up", "/x?connection_type=X", "/x?start_date=yesterday", "/x?protocol=tcp"} {
		_, err := parseQuery(httptest.NewRequest("GET", bad, nil), true)
		assert.Error(t, err, bad)
	}
}

func TestRetentionAndRollup(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(t.TempDir())
	require.NoError(t, err)
	defer st.Close()

	now := time.Date(2026, 3, 10, 12, 30, 0, 0, time.UTC)
	mk := func(id byte, at time.Time, bytes uint64) Row {
		r := row(id, "laptop", "100.64.0.10", "192.168.1.5", 445, 6)
		r.TS, r.WindowStart, r.WindowEnd = at.UnixMilli(), at.UnixMilli(), at.UnixMilli()
		r.RxBytes = bytes
		return r
	}
	storeRows(t, st,
		mk(1, now.Add(-2*time.Hour+time.Minute), 10), mk(2, now.Add(-2*time.Hour+2*time.Minute), 20), // 10:xx
		mk(3, now.Add(-time.Hour), 5), // 11:30
		mk(4, now.Add(-5*time.Minute), 7), // 12:25, hour still open
		mk(5, now.AddDate(0, 0, -10), 1),
	)
	n, err := st.Rollup(ctx, now, 10*time.Minute)
	require.NoError(t, err)
	assert.Equal(t, 3, n, "10 days ago, 10:00 (2 rows merged), 11:00; 12:00 still open")

	var sum, events int
	require.NoError(t, st.db.QueryRow(`SELECT rx_bytes, events FROM flows_hourly WHERE hour = ?`,
		now.Truncate(time.Hour).Add(-2*time.Hour).UnixMilli()).Scan(&sum, &events))
	assert.Equal(t, 30, sum)
	assert.Equal(t, 2, events)

	// A late event for 11:00 is counted on the next run (last two hours are recomputed).
	storeRows(t, st, mk(6, now.Add(-time.Hour+time.Minute), 100))
	_, err = st.Rollup(ctx, now.Add(time.Hour), 10*time.Minute)
	require.NoError(t, err)
	require.NoError(t, st.db.QueryRow(`SELECT rx_bytes FROM flows_hourly WHERE hour = ?`,
		now.Truncate(time.Hour).Add(-time.Hour).UnixMilli()).Scan(&sum))
	assert.Equal(t, 105, sum)

	del, err := st.DeleteOlderThan(ctx, "acc", now.AddDate(0, 0, -7))
	require.NoError(t, err)
	assert.Equal(t, int64(1), del)
	del, err = st.DeleteRollupOlderThan(ctx, "acc", now.AddDate(0, 0, -7))
	require.NoError(t, err)
	assert.Equal(t, int64(1), del)
	accs, err := st.Accounts(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"acc"}, accs)
}
