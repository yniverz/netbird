package peers

// [custom] Tests for fixed overlay addresses of embedded proxy peers (proxy_peer_ip.go).

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	peerlivenesscontroller "github.com/netbirdio/netbird/management/internals/controllers/peerliveness/controller"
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

func TestParseProxyPeerPins(t *testing.T) {
	pins, err := parseProxyPeerPins(" proxy.example.com = 100.64.0.3 , proxy.example.com=fd00:1234::3,,other.example.com=::ffff:100.64.0.4 ")
	require.NoError(t, err)
	assert.Equal(t, map[string]proxyPeerPin{
		"proxy.example.com": {v4: netip.MustParseAddr("100.64.0.3"), v6: netip.MustParseAddr("fd00:1234::3")},
		"other.example.com": {v4: netip.MustParseAddr("100.64.0.4")},
	}, pins)

	pins, err = parseProxyPeerPins("")
	require.NoError(t, err)
	assert.Empty(t, pins)

	for _, bad := range []string{
		"100.64.0.3",
		"=100.64.0.3",
		"proxy.example.com=",
		"proxy.example.com=not-an-ip",
		"proxy.example.com=fe80::1%eth0",
		"proxy.example.com=100.64.0.3,proxy.example.com=100.64.0.4",
		"proxy.example.com=fd00::3,proxy.example.com=fd00::4",
	} {
		_, err := parseProxyPeerPins(bad)
		assert.Error(t, err, bad)
	}
}

type pinTestEnv struct {
	m        *managerImpl
	store    *store.MockStore
	txStore  *store.MockStore
	accounts *account.MockManager
	nmc      *network_map.MockController
}

func newPinTestEnv(t *testing.T) *pinTestEnv {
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
	return e
}

func proxyPeer(id, ip, ipv6 string) *peer.Peer {
	p := &peer.Peer{
		ID:        id,
		Name:      "proxy-" + id,
		Ephemeral: true,
		ProxyMeta: peer.ProxyMeta{Embedded: true, Cluster: pinTestCluster},
		Status:    &peer.PeerStatus{},
		IP:        netip.MustParseAddr(ip),
	}
	if ipv6 != "" {
		p.IPv6 = netip.MustParseAddr(ipv6)
	}
	return p
}

func (e *pinTestEnv) expectPeer(p *peer.Peer) {
	e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(p.ID, nil)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, p.ID).Return(p, nil)
}

func (e *pinTestEnv) expectHolder(addr string, holder *peer.Peer) {
	call := e.store.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, pinTestAccount, net.IP(netip.MustParseAddr(addr).AsSlice()))
	if holder == nil {
		call.Return(nil, status.Errorf(status.NotFound, "peer with ip %s not found", addr))
		return
	}
	call.Return(holder, nil)
}

func TestPinProxyPeer_FreeAddress(t *testing.T) {
	e := newPinTestEnv(t)
	p := proxyPeer("new", "100.64.20.7", "fd00:1234::77")
	pin := proxyPeerPin{v4: netip.MustParseAddr("100.64.0.3"), v6: netip.MustParseAddr("fd00:1234::3")}

	e.expectPeer(p)
	e.expectHolder("100.64.0.3", nil)
	e.expectHolder("fd00:1234::3", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", pin.v4).Return(nil)
	e.accounts.EXPECT().UpdatePeerIPv6(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", pin.v6).Return(nil)

	assert.NoError(t, e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, pin))
}

func TestPinProxyPeer_AlreadyPinned(t *testing.T) {
	e := newPinTestEnv(t)
	p := proxyPeer("new", "100.64.0.3", "fd00:1234::3")
	e.expectPeer(p)

	pin := proxyPeerPin{v4: p.IP, v6: p.IPv6}
	assert.NoError(t, e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, pin))
}

func TestPinProxyPeer_DeletesEarlierProxyPeerOfSameCluster(t *testing.T) {
	e := newPinTestEnv(t)
	p := proxyPeer("new", "100.64.20.7", "")
	old := proxyPeer("old", "100.64.0.3", "")
	pin := proxyPeerPin{v4: old.IP}

	e.expectPeer(p)
	e.expectHolder("100.64.0.3", old)

	// DeletePeers for the earlier proxy peer.
	e.store.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, pinTestAccount).Return(&types.Settings{}, nil)
	e.nmc.EXPECT().GetDNSDomain(gomock.Any()).Return("netbird.selfhosted")
	e.store.EXPECT().ExecuteInTransaction(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, fn func(store.Store) error) error { return fn(e.txStore) })
	e.txStore.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, "old").Return(old, nil)
	e.txStore.EXPECT().RemovePeerFromAllGroups(gomock.Any(), "old").Return(nil)
	e.txStore.EXPECT().GetPolicyRulesByResourceID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, "old").Return(nil, nil)
	e.txStore.EXPECT().DeletePeer(gomock.Any(), pinTestAccount, "old").Return(nil)
	e.txStore.EXPECT().IncrementNetworkSerial(gomock.Any(), pinTestAccount).Return(nil)
	e.accounts.EXPECT().UpdateAccountPeers(gomock.Any(), pinTestAccount, gomock.Any())

	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", pin.v4).Return(nil)

	assert.NoError(t, e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, pin))
}

func TestPinProxyPeer_LeavesOtherHoldersAlone(t *testing.T) {
	regular := &peer.Peer{ID: "laptop", Name: "laptop", IP: netip.MustParseAddr("100.64.0.3")}
	otherCluster := proxyPeer("other", "100.64.0.3", "")
	otherCluster.ProxyMeta.Cluster = "other.example.com"

	for name, holder := range map[string]*peer.Peer{"regular peer": regular, "proxy of another cluster": otherCluster} {
		t.Run(name, func(t *testing.T) {
			e := newPinTestEnv(t)
			e.expectPeer(proxyPeer("new", "100.64.20.7", ""))
			e.expectHolder("100.64.0.3", holder)
			// No DeletePeers, no UpdatePeerIP: the mocks fail on any unexpected call.

			err := e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, proxyPeerPin{v4: holder.IP})
			assert.ErrorContains(t, err, "is used by peer "+holder.ID)
		})
	}
}

func TestPinProxyPeer_IPv6PinWithoutIPv6KeepsIPv4Pin(t *testing.T) {
	e := newPinTestEnv(t)
	p := proxyPeer("new", "100.64.20.7", "")
	pin := proxyPeerPin{v4: netip.MustParseAddr("100.64.0.3"), v6: netip.MustParseAddr("fd00:1234::3")}

	e.expectPeer(p)
	e.expectHolder("100.64.0.3", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, "new", pin.v4).Return(nil)

	assert.ErrorContains(t, e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, pin), "no IPv6 address")
}

func TestPinProxyPeer_RefusesNonProxyPeer(t *testing.T) {
	e := newPinTestEnv(t)
	e.expectPeer(&peer.Peer{ID: "laptop", IP: netip.MustParseAddr("100.64.20.7")})

	err := e.m.pinProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster, proxyPeerPin{v4: netip.MustParseAddr("100.64.0.3")})
	assert.ErrorContains(t, err, "not an embedded proxy peer")
}

func TestCreateProxyPeer_AppliesPin(t *testing.T) {
	orig := loadProxyPeerPins
	t.Cleanup(func() { loadProxyPeerPins = orig })
	pin := proxyPeerPin{v4: netip.MustParseAddr("100.64.0.3")}
	loadProxyPeerPins = func() (map[string]proxyPeerPin, error) {
		return map[string]proxyPeerPin{pinTestCluster: pin}, nil
	}

	e := newPinTestEnv(t)
	created := proxyPeer("new", "100.64.20.7", "")
	gomock.InOrder(
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(created, nil, nil, false, nil),
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(created.ID, nil),
	)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, created.ID).Return(created, nil)
	e.expectHolder("100.64.0.3", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, created.ID, pin.v4).Return(nil)

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}

func TestCreateProxyPeer_PinFailureDoesNotFailRegistration(t *testing.T) {
	orig := loadProxyPeerPins
	t.Cleanup(func() { loadProxyPeerPins = orig })
	loadProxyPeerPins = func() (map[string]proxyPeerPin, error) {
		return map[string]proxyPeerPin{pinTestCluster: {v4: netip.MustParseAddr("100.64.0.3")}}, nil
	}

	e := newPinTestEnv(t)
	created := proxyPeer("new", "100.64.20.7", "")
	gomock.InOrder(
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found")),
		e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(created, nil, nil, false, nil),
		e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return(created.ID, nil),
	)
	e.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, pinTestAccount, created.ID).Return(created, nil)
	e.expectHolder("100.64.0.3", nil)
	e.accounts.EXPECT().UpdatePeerIP(gomock.Any(), pinTestAccount, activity.SystemInitiator, created.ID, gomock.Any()).
		Return(status.Errorf(status.InvalidArgument, "IP is reserved"))

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}

func TestCreateProxyPeer_NoPinsConfigured(t *testing.T) {
	orig := loadProxyPeerPins
	t.Cleanup(func() { loadProxyPeerPins = orig })
	loadProxyPeerPins = func() (map[string]proxyPeerPin, error) { return map[string]proxyPeerPin{}, nil }

	e := newPinTestEnv(t)
	e.store.EXPECT().GetPeerIDByKey(gomock.Any(), store.LockingStrengthNone, pinTestKey).Return("", status.Errorf(status.NotFound, "not found"))
	e.accounts.EXPECT().AddPeer(gomock.Any(), pinTestAccount, "", "", gomock.Any(), true).Return(proxyPeer("new", "100.64.20.7", ""), nil, nil, false, nil)

	assert.NoError(t, e.m.CreateProxyPeer(context.Background(), pinTestAccount, pinTestKey, pinTestCluster))
}
