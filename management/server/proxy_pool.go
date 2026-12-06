package server

// [custom] Reservation of the reverse-proxy peer address pools
// (management/internals/modules/peers/proxypool) for manual IP changes.

import (
	"net/netip"

	"github.com/netbirdio/netbird/management/internals/modules/peers/proxypool"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

// checkProxyPoolAssignment refuses newIP for peerID when it lies in the pool of
// a proxy cluster the peer is not an embedded proxy peer of.
func checkProxyPoolAssignment(peers []*nbpeer.Peer, peerID string, newIP netip.Addr) error {
	for _, p := range peers {
		if p.ID == peerID {
			return proxypool.CheckAssign(p.ProxyMeta.Embedded, p.ProxyMeta.Cluster, newIP)
		}
	}
	return proxypool.CheckAssign(false, "", newIP)
}
