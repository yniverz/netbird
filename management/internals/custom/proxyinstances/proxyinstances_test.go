package proxyinstances

import (
	"net"
	"net/netip"
	"testing"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

func TestListOnlyProxyPeers(t *testing.T) {
	proxy := &nbpeer.Peer{ID: "p1", Name: "proxy-1", IP: netip.MustParseAddr("100.64.0.5"),
		Meta:      nbpeer.PeerSystemMeta{Hostname: "ingress-proxy-x", NetworkAddresses: []nbpeer.NetworkAddress{{NetIP: netip.MustParsePrefix("10.9.8.25/24"), Mac: "02:00:00:00:00:01"}}},
		ProxyMeta: nbpeer.ProxyMeta{Embedded: true, Cluster: "b.proxy.example.com"},
		Location:  nbpeer.Location{ConnectionIP: net.ParseIP("203.0.113.7")},
		Status:    &nbpeer.PeerStatus{Connected: true}}
	other := &nbpeer.Peer{ID: "p2", Name: "laptop"}
	got := List([]*nbpeer.Peer{other, proxy, nil})
	if len(got) != 1 {
		t.Fatalf("want 1 instance, got %+v", got)
	}
	in := got[0]
	if in.Cluster != "b.proxy.example.com" || in.IP != "100.64.0.5" || len(in.Addresses) != 1 || in.Addresses[0].IP != "10.9.8.25/24" ||
		in.ConnectionIP != "203.0.113.7" || !in.Connected {
		t.Fatalf("got %+v", in)
	}
}
