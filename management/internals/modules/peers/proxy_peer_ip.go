package peers

// [custom] Fixed overlay addresses for embedded reverse-proxy peers.
//
// Every proxy start generates a new WireGuard key and therefore registers a new
// ephemeral peer with a random overlay address. NB_PROXY_PEER_IPS pins the
// address(es) per proxy cluster so services can trust the proxy by its mesh IP:
//
//	NB_PROXY_PEER_IPS=proxy.example.com=100.64.0.3,proxy.example.com=fd00:1234::3
//
// Entries are comma separated "<cluster>=<address>", at most one IPv4 and one
// IPv6 address per cluster. The cluster is the proxy's NB_PROXY_DOMAIN.
//
// After CreateProxyPeer has registered a peer it is moved to the pinned address
// through the regular peer IP update path (validation, activity event, network
// map update). An earlier embedded proxy peer of the same cluster that still
// holds the address is deleted first; any other holder is left alone and the
// new peer keeps its random address. Failures are logged and never fail the
// proxy registration, so the proxy works without the pin, as upstream.
//
// Only meant for clusters with a single proxy instance: two instances of one
// cluster would take the address from each other on every start.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
)

const envProxyPeerIPs = "NB_PROXY_PEER_IPS"

// proxyPeerPin holds the pinned addresses of one cluster; zero values are unset.
type proxyPeerPin struct {
	v4 netip.Addr
	v6 netip.Addr
}

var loadProxyPeerPins = sync.OnceValues(func() (map[string]proxyPeerPin, error) {
	pins, err := parseProxyPeerPins(os.Getenv(envProxyPeerIPs))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envProxyPeerIPs, err)
	}
	for cluster, pin := range pins {
		log.Infof("embedded proxy peers of cluster %s get the fixed address(es) %s", cluster, pin)
	}
	return pins, nil
})

func (p proxyPeerPin) String() string {
	var parts []string
	for _, a := range []netip.Addr{p.v4, p.v6} {
		if a.IsValid() {
			parts = append(parts, a.String())
		}
	}
	return strings.Join(parts, ", ")
}

func parseProxyPeerPins(value string) (map[string]proxyPeerPin, error) {
	pins := make(map[string]proxyPeerPin)
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		cluster, addrText, ok := strings.Cut(entry, "=")
		cluster, addrText = strings.TrimSpace(cluster), strings.TrimSpace(addrText)
		if !ok || cluster == "" || addrText == "" {
			return nil, fmt.Errorf("entry %q: want <cluster>=<address>", entry)
		}
		addr, err := netip.ParseAddr(addrText)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", entry, err)
		}
		addr = addr.Unmap()
		if addr.Zone() != "" {
			return nil, fmt.Errorf("entry %q: address must not have a zone", entry)
		}

		pin := pins[cluster]
		slot := &pin.v6
		if addr.Is4() {
			slot = &pin.v4
		}
		if slot.IsValid() {
			return nil, fmt.Errorf("cluster %s: more than one %s address", cluster, addrFamily(addr))
		}
		*slot = addr
		pins[cluster] = pin
	}
	return pins, nil
}

func addrFamily(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// applyProxyPeerPins moves the embedded proxy peer with peerKey to the
// addresses pinned for its cluster, if any. Errors are only logged.
func (m *managerImpl) applyProxyPeerPins(ctx context.Context, accountID, peerKey, cluster string) {
	pins, err := loadProxyPeerPins()
	if err != nil {
		log.WithContext(ctx).Errorf("ignoring fixed proxy peer addresses: %v", err)
		return
	}
	pin, ok := pins[cluster]
	if !ok {
		return
	}
	if err := m.pinProxyPeer(ctx, accountID, peerKey, cluster, pin); err != nil {
		log.WithContext(ctx).Errorf("embedded proxy peer of cluster %s keeps its random address: %v", cluster, err)
	}
}

func (m *managerImpl) pinProxyPeer(ctx context.Context, accountID, peerKey, cluster string, pin proxyPeerPin) error {
	peerID, err := m.store.GetPeerIDByKey(ctx, store.LockingStrengthNone, peerKey)
	if err != nil {
		return fmt.Errorf("look up proxy peer: %w", err)
	}
	p, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return fmt.Errorf("get proxy peer %s: %w", peerID, err)
	}
	if !p.ProxyMeta.Embedded || p.ProxyMeta.Cluster != cluster {
		return fmt.Errorf("peer %s is not an embedded proxy peer of cluster %s", p.ID, cluster)
	}

	var errs []error
	if pin.v4.IsValid() && p.IP != pin.v4 {
		if err := m.takeProxyPeerAddr(ctx, accountID, p, pin.v4); err != nil {
			errs = append(errs, err)
		} else if err := m.accountManager.UpdatePeerIP(ctx, accountID, activity.SystemInitiator, p.ID, pin.v4); err != nil {
			errs = append(errs, fmt.Errorf("set %s: %w", pin.v4, err))
		} else {
			log.WithContext(ctx).Infof("embedded proxy peer %s of cluster %s moved from %s to %s", p.ID, cluster, p.IP, pin.v4)
		}
	}
	if pin.v6.IsValid() && p.IPv6 != pin.v6 {
		switch {
		case !p.IPv6.IsValid():
			errs = append(errs, fmt.Errorf("pinned %s, but the peer has no IPv6 address (IPv6 not enabled for the account)", pin.v6))
		default:
			if err := m.takeProxyPeerAddr(ctx, accountID, p, pin.v6); err != nil {
				errs = append(errs, err)
			} else if err := m.accountManager.UpdatePeerIPv6(ctx, accountID, activity.SystemInitiator, p.ID, pin.v6); err != nil {
				errs = append(errs, fmt.Errorf("set %s: %w", pin.v6, err))
			} else {
				log.WithContext(ctx).Infof("embedded proxy peer %s of cluster %s moved from %s to %s", p.ID, cluster, p.IPv6, pin.v6)
			}
		}
	}
	return errors.Join(errs...)
}

// takeProxyPeerAddr frees addr for self by deleting an earlier embedded proxy
// peer of the same cluster that still holds it. Any other holder is an error.
func (m *managerImpl) takeProxyPeerAddr(ctx context.Context, accountID string, self *peer.Peer, addr netip.Addr) error {
	holder, err := m.store.GetPeerByIP(ctx, store.LockingStrengthNone, accountID, net.IP(addr.AsSlice()))
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
			return nil
		}
		return fmt.Errorf("look up holder of %s: %w", addr, err)
	}
	if holder.ID == self.ID {
		return nil
	}
	if !holder.ProxyMeta.Embedded || holder.ProxyMeta.Cluster != self.ProxyMeta.Cluster {
		return fmt.Errorf("%s is used by peer %s (%s), not by an earlier proxy peer of cluster %s", addr, holder.ID, holder.Name, self.ProxyMeta.Cluster)
	}
	log.WithContext(ctx).Infof("deleting earlier embedded proxy peer %s of cluster %s to free %s", holder.ID, self.ProxyMeta.Cluster, addr)
	if err := m.DeletePeers(ctx, accountID, []string{holder.ID}, activity.SystemInitiator, false); err != nil {
		return fmt.Errorf("delete earlier proxy peer %s: %w", holder.ID, err)
	}
	return nil
}
