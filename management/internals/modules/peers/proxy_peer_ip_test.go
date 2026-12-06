package peers

// [custom] Tests for moving embedded proxy peers into their cluster's address pool (proxy_peer_ip.go).

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	peerlivenesscontroller "github.com/netbirdio/netbird/management/internals/controllers/peerliveness/controller"
	"github.com/netbirdio/netbird/management/internals/modules/peers/proxypool"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	pinTestAccount = "test-account"
	pinTestCluster = "proxy.example.com"
	pinTestKey     = "proxy-wg-key"
)

type pinTestEnv struct {
	m        *managerImpl
	store    *store.MockStore
	txStore  *store.MockStore
	accounts *account.MockManager
	nmc      *network_map.MockController
}

func newPinTestEnv(t *testing.T, pools string) *pinTestEnv {
	t.Cleanup(proxypool.Set(proxypool.MustParse(pools)))
	ctrl := gomock.NewController(t)
	s := store.NewMockStore(ctrl)
	e := &pinTestEnv{
		store:    s,
		txStore:  store.NewMockStore(ctrl),
		accounts: account.NewMockManager(ctrl),
		nmc:      network_map.NewMockController(ctrl),
	}
	e.m = NewManager(s, permissions.NewMockManager(ctrl), peerlivenesscontroller.NewController(s)).(*managerImpl)
	e.m.accountManager = e.accounts
	e.m.networkMapController = e.nmc
	s.EXPECT().GetAccountNetwork(gomock.Any(), store.LockingStrengthNone, pinTestAccount).
		Return(&types.Network{Net: net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}}, nil).AnyTimes()
	return e
}

func proxyPeer(id, ip, ipv6 string, connected bool, lastSeen time.Time) *peer.Peer {
	p := &peer.Peer{
		ID:        id,
		Name:      "proxy-" + id,
		Ephemeral: true,
		ProxyMeta: peer.ProxyMeta{Embedded: true, Cluster: pinTestCluster},
		Status:    &peer.PeerStatus{Connected: connected, LastSeen: lastSeen},
		IP:        netip.MustParseAddr(ip),
	}
	if ipv6 != "" {
		p.IPv6 = netip.MustParseAddr(ipv6)
	}
	return p
}

func (e *pinTestEnv) expectPeer(p *peer.Peer) {
	e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(p.ID, nil)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, p.ID).Return(p, nil).AnyTimes()
}

func (e *pinTestEnv) expectHolder(addr string, holder *peer.Peer) {
	call := e.store.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, pinTestAccount, net.IP(netip.MustParseAddr(addr).AsSlice()))
	if holder == nil {
		call.Return(nil, status.Errorf(status.NotFound, "peer with ip %s not found", addr))
		return
	}
	call.Return(holder, nil)
}

func (e *pinTestEnv) expectDelete(p *peer.Peer) {
	e.store.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, pinTestAccount).Return(&types.Settings{}, nil)
	e.nmc.EXPECT().GetDNSDomain(gomock.Any()).Return("netbird.selfhosted")
	e.store.EXPECT().ExecuteInTransaction(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, fn func(store.Store) error) error { return fn(e.txStore) })
	e.txStore.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, p.ID).Return(p, nil)
	e.txStore.EXPECT().RemovePeerFromAllGroups(gomock.Any(), p.ID).Return(nil)
	e.txStore.EXPECT().GetPolicyRulesByResourceID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, p.ID).Return(nil, nil)
	e.txStore.EXPECT().DeletePeer(gomock.Any(), pinTestAccount, p.ID).Return(nil)
	e.txStore.EXPECT().IncrementNetworkSerial(gomock.Any(), pinTestAccount).Return(nil)
	e.accounts.EXPECT().UpdateAccountPeers(gomock.Any(), pinTestAccount, gomock.Any())
}

func (e *pinTestEnv) pin(t *testing.T) error {
	t.Helper()
	pool, ok := proxypool.Current().For(pinTestCluster)
	require.True(t, ok)
	return e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pool)
}

func TestPinProxyPeer_LowestFreeAddress(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30,"+pinTestCluster+"=fd00:1234::4/126")
	now := time.Now()
	p := proxyPeer("new", "100.64.20.7", "fd00:1234::77", true, now)

	e.expectPeer(p)
	e.expectHolder("100.64.0.4", proxyPeer("other", "100.64.0.4", "", true, now)) // a second, live instance
	e.expectHolder("100.64.0.5", nil)
	e.expectHolder("fd00:1234::4", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.5")).Return(nil)
	e.accounts.EXPECT().UpdatePeerIPv6(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("fd00:1234::4")).Return(nil)

	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_AlreadyInPool(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30,"+pinTestCluster+"=fd00:1234::4/126")
	e.expectPeer(proxyPeer("new", "100.64.0.6", "fd00:1234::7", true, time.Now()))
	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_SingleAddressPool(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.3")
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, time.Now()))
	e.expectHolder("100.64.0.3", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.3")).Return(nil)
	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_SkipsForeignHoldersAndNeverDeletesThem(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/31")
	now := time.Now()
	laptop := &peer.Peer{ID: "laptop", Name: "laptop", IP: netip.MustParseAddr("100.64.0.4"), Status: &peer.PeerStatus{}}
	otherCluster := proxyPeer("other", "100.64.0.5", "", false, now.Add(-time.Hour))
	otherCluster.ProxyMeta.Cluster = "other.example.com"

	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, now))
	e.expectHolder("100.64.0.4", laptop)
	e.expectHolder("100.64.0.5", otherCluster)
	// No DeletePeers, no UpdatePeerIP: the mocks fail on any unexpected call.

	assert.ErrorContains(t, e.pin(t), "pool 100.64.0.4/31 is full (0 connected proxy peers, 2 other peers)")
}

func TestPinProxyPeer_FullPoolReusesLongestDisconnected(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30")
	now := time.Now()
	live := proxyPeer("live", "100.64.0.4", "", true, now)
	recent := proxyPeer("recent", "100.64.0.5", "", false, now.Add(-time.Minute))
	oldest := proxyPeer("oldest", "100.64.0.6", "", false, now.Add(-time.Hour))
	older := proxyPeer("older", "100.64.0.7", "", false, now.Add(-10*time.Minute))

	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, now))
	for _, h := range []*peer.Peer{live, recent, oldest, older} {
		e.expectHolder(h.IP.String(), h)
	}
	e.expectDelete(oldest)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", oldest.IP).Return(nil)

	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_FullPoolOfLiveProxies(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/31")
	now := time.Now()
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, now))
	e.expectHolder("100.64.0.4", proxyPeer("a", "100.64.0.4", "", true, now))
	e.expectHolder("100.64.0.5", proxyPeer("b", "100.64.0.5", "", true, now))

	assert.ErrorContains(t, e.pin(t), "is full (2 connected proxy peers, 0 other peers)")
}

func TestPinProxyPeer_RetriesWhenAddressTakenMeanwhile(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30")
	now := time.Now()
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, now))
	gomock.InOrder(
		e.store.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, pinTestAccount, net.IP(netip.MustParseAddr("100.64.0.4").AsSlice())).
			Return(nil, status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.4")).
			Return(status.Errorf(status.InvalidArgument, "IP 100.64.0.4 is already assigned to peer x")),
		e.store.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, pinTestAccount, net.IP(netip.MustParseAddr("100.64.0.4").AsSlice())).
			Return(proxyPeer("x", "100.64.0.4", "", true, now), nil),
		e.store.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, pinTestAccount, net.IP(netip.MustParseAddr("100.64.0.5").AsSlice())).
			Return(nil, status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.5")).Return(nil),
	)
	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_SkipsReservedAccountAddresses(t *testing.T) {
	// 100.64.0.0 is the account network address: never assigned to a peer.
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.0/31")
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, time.Now()))
	e.expectHolder("100.64.0.1", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.1")).Return(nil)
	assert.NoError(t, e.pin(t))
}

func TestPinProxyPeer_PoolOutsideAccountNetwork(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=10.9.0.4/30")
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, time.Now()))
	assert.ErrorContains(t, e.pin(t), "outside the account network 100.64.0.0/16")
}

func TestPinProxyPeer_IPv6PoolWithoutIPv6KeepsIPv4(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30,"+pinTestCluster+"=fd00:1234::4/126")
	e.expectPeer(proxyPeer("new", "100.64.20.7", "", true, time.Now()))
	e.expectHolder("100.64.0.4", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", netip.MustParseAddr("100.64.0.4")).Return(nil)
	assert.ErrorContains(t, e.pin(t), "no IPv6 address")
}

func TestPinProxyPeer_RefusesNonProxyPeer(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30")
	e.expectPeer(&peer.Peer{ID: "laptop", IP: netip.MustParseAddr("100.64.20.7")})
	assert.ErrorContains(t, e.pin(t), "not an embedded proxy peer")
}

func TestCreateProxyPeer_AppliesPool(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/30")
	created := proxyPeer("new", "100.64.20.7", "", false, time.Now())
	gomock.InOrder(
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(created, nil, nil, false, nil),
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(created.ID, nil),
	)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, created.ID).Return(created, nil)
	e.expectHolder("100.64.0.4", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, created.ID, netip.MustParseAddr("100.64.0.4")).Return(nil)

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}

func TestCreateProxyPeer_PoolFailureDoesNotFailRegistration(t *testing.T) {
	e := newPinTestEnv(t, pinTestCluster+"=100.64.0.4/32")
	created := proxyPeer("new", "100.64.20.7", "", false, time.Now())
	gomock.InOrder(
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(created, nil, nil, false, nil),
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(created.ID, nil),
	)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, created.ID).Return(created, nil).AnyTimes()
	e.store.EXPECT().GetPeerByIP(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, status.Errorf(status.NotFound, "not found")).AnyTimes()
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, created.ID, gomock.Any()).
		Return(status.Errorf(status.InvalidArgument, "IP is reserved")).Times(pinAttempts)

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}

func TestCreateProxyPeer_NoPoolForCluster(t *testing.T) {
	e := newPinTestEnv(t, "other.example.com=100.64.0.4/30")
	e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found"))
	e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(proxyPeer("new", "100.64.20.7", "", false, time.Now()), nil, nil, false, nil)

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}
