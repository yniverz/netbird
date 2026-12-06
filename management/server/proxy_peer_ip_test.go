package server

// [custom] Contract tests for the reverse-proxy peer address pools
// (management/internals/modules/peers/proxypool, peers/proxy_peer_ip.go) against
// the real account manager and store:
//   - an embedded proxy peer may be moved into its cluster's pool by the system,
//   - any other peer is refused a pool address (API / dashboard IP change),
//   - random allocation never hands out a pool address.
// If an upstream release breaks one of these, this test fails during the rebase.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/internals/modules/peers/proxypool"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

const poolTestCluster = "proxy.example.com"

func addTestProxyPeer(t *testing.T, manager *DefaultAccountManager, accountID, cluster string) *nbpeer.Peer {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	name := "proxy-" + key.PublicKey().String()[:8]
	// Same fields as peers.managerImpl.CreateProxyPeer.
	p, _, _, _, err := manager.AddPeer(context.Background(), accountID, "", "", &nbpeer.Peer{
		Ephemeral: true,
		ProxyMeta: nbpeer.ProxyMeta{Cluster: cluster, Embedded: true},
		Name:      name,
		Key:       key.PublicKey().String(),
		Meta:      nbpeer.PeerSystemMeta{Hostname: name, GoOS: "proxy", OS: "proxy"},
	}, true)
	require.NoError(t, err)
	return p
}

func TestProxyPeerPools_ManualAssignment(t *testing.T) {
	manager, _, account, regular, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	network, err := manager.Store.GetAccountNetwork(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	v6Base := netip.MustParsePrefix(network.NetV6.String()).Masked().Addr()
	v4Pool := netip.MustParsePrefix("100.64.0.4/30")
	v6Pool := netip.PrefixFrom(v6Base.Next().Next().Next().Next(), 126)
	t.Cleanup(proxypool.Set(proxypool.MustParse(fmt.Sprintf("%s=%s,%s=%s,other.example.com=100.64.0.9", poolTestCluster, v4Pool, poolTestCluster, v6Pool))))

	proxy := addTestProxyPeer(t, manager, account.Id, poolTestCluster)
	otherProxy := addTestProxyPeer(t, manager, account.Id, "other.example.com")
	require.True(t, proxy.IPv6.IsValid(), "embedded proxy peers get IPv6 when the account has it enabled")
	require.False(t, v4Pool.Contains(proxy.IP), "random allocation stays out of the pool")

	v4 := netip.MustParseAddr("100.64.0.5")
	v6 := v6Pool.Addr().Next()

	t.Run("proxy of the cluster may enter its pool", func(t *testing.T) {
		require.NoError(t, manager.UpdatePeerIP(ctx, account.Id, activity.SystemInitiator, proxy.ID, v4))
		require.NoError(t, manager.UpdatePeerIPv6(ctx, account.Id, activity.SystemInitiator, proxy.ID, v6))
		byV4, err := manager.Store.GetPeerByIP(ctx, store.LockingStrengthNone, account.Id, net.IP(v4.AsSlice()))
		require.NoError(t, err)
		assert.Equal(t, proxy.ID, byV4.ID)
		byV6, err := manager.Store.GetPeerByIP(ctx, store.LockingStrengthNone, account.Id, net.IP(v6.AsSlice()))
		require.NoError(t, err)
		assert.Equal(t, proxy.ID, byV6.ID)
	})

	t.Run("a regular peer is refused a free pool address", func(t *testing.T) {
		err := manager.UpdatePeerIP(ctx, account.Id, userID, regular.ID, netip.MustParseAddr("100.64.0.6"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reserved for the reverse proxy peers of cluster "+poolTestCluster)

		err = manager.UpdatePeerIPv6(ctx, account.Id, userID, regular.ID, v6Pool.Addr())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reserved for the reverse proxy peers of cluster "+poolTestCluster)
	})

	t.Run("a proxy of another cluster is refused", func(t *testing.T) {
		err := manager.UpdatePeerIP(ctx, account.Id, activity.SystemInitiator, otherProxy.ID, netip.MustParseAddr("100.64.0.7"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reserved for the reverse proxy peers of cluster "+poolTestCluster)
	})

	t.Run("addresses outside every pool are unaffected", func(t *testing.T) {
		require.NoError(t, manager.UpdatePeerIP(ctx, account.Id, userID, regular.ID, netip.MustParseAddr("100.64.0.20")))
	})
}

func TestProxyPeerPools_RandomAllocationAvoidsPools(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)
	ctx := context.Background()

	// A /24 pool in a /22 network: without the reservation a quarter of all new
	// peers would land in the pool (40 peers all missing it: p ≈ 1e-5).
	account := newAccountWithId(ctx, "pool_account", userID, "", "", "", false)
	account.Network.Net = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(22, 32)}
	require.NoError(t, manager.Store.SaveAccount(ctx, account))
	pool := netip.MustParsePrefix("100.64.1.0/24")
	t.Cleanup(proxypool.Set(proxypool.MustParse(poolTestCluster + "=" + pool.String())))

	for i := 0; i < 40; i++ {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		p, _, _, _, err := manager.AddPeer(ctx, "", "", userID, &nbpeer.Peer{
			Key:  key.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: fmt.Sprintf("pool-test-%d", i)},
		}, false)
		require.NoError(t, err)
		require.Falsef(t, pool.Contains(p.IP), "peer %d got %s from the reserved pool", i, p.IP)
	}
}
