package server

// [custom] Contract test for fixed embedded proxy peer addresses
// (management/internals/modules/peers/proxy_peer_ip.go): the account manager must
// accept IPv4 and IPv6 updates of an embedded proxy peer by the system initiator.
// If an upstream release breaks this, the pin stops working; this test fails
// during the rebase instead.

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

func TestDefaultAccountManager_UpdatePeerIP_EmbeddedProxyPeer(t *testing.T) {
	manager, _, account, _, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	// Same fields as peers.managerImpl.CreateProxyPeer.
	proxy, _, _, _, err := manager.AddPeer(ctx, account.Id, "", "", &nbpeer.Peer{
		Ephemeral: true,
		ProxyMeta: nbpeer.ProxyMeta{Cluster: "proxy.example.com", Embedded: true},
		Name:      "proxy-test",
		Key:       key.PublicKey().String(),
		Meta:      nbpeer.PeerSystemMeta{Hostname: "proxy-test", GoOS: "proxy", OS: "proxy"},
	}, true)
	require.NoError(t, err)
	require.True(t, proxy.IPv6.IsValid(), "embedded proxy peers get IPv6 when the account has it enabled")

	network, err := manager.Store.GetAccountNetwork(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	v4 := netip.MustParsePrefix(network.Net.String()).Masked().Addr().Next().Next().Next()
	v6 := netip.MustParsePrefix(network.NetV6.String()).Masked().Addr().Next().Next().Next()
	require.NotEqual(t, v4, proxy.IP)

	require.NoError(t, manager.UpdatePeerIP(ctx, account.Id, activity.SystemInitiator, proxy.ID, v4))
	require.NoError(t, manager.UpdatePeerIPv6(ctx, account.Id, activity.SystemInitiator, proxy.ID, v6))

	byV4, err := manager.Store.GetPeerByIP(ctx, store.LockingStrengthNone, account.Id, net.IP(v4.AsSlice()))
	require.NoError(t, err)
	assert.Equal(t, proxy.ID, byV4.ID)
	byV6, err := manager.Store.GetPeerByIP(ctx, store.LockingStrengthNone, account.Id, net.IP(v6.AsSlice()))
	require.NoError(t, err)
	assert.Equal(t, proxy.ID, byV6.ID)
	assert.True(t, byV6.ProxyMeta.Embedded)
}
