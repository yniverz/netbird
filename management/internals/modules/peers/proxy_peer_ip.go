package peers

// [custom] Address pools for embedded reverse-proxy peers (configuration and
// reservation: package proxypool).
//
// After CreateProxyPeer has registered a proxy peer with a random address, it
// is moved into its cluster's pool through the regular peer IP update path
// (validation, activity event, network map update). It takes the lowest pool
// address that no peer holds. When every address is held, the proxy peer of
// the same cluster that has been disconnected longest is deleted and its
// address reused; connected proxy peers and any other peer are never touched.
// Failures are logged and never fail the proxy registration: the proxy then
// keeps its random address, as upstream.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/peers/proxypool"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

// pinAttempts bounds retries when another proxy takes the chosen address first.
const pinAttempts = 3

// applyProxyPeerPins moves the embedded proxy peer with peerKey into the pools
// of its cluster, if any. Errors are only logged.
func (m *managerImpl) applyProxyPeerPins(ctx context.Context, accountID, peerKey, cluster string) {
	pool, ok := proxypool.Current().For(cluster)
	if !ok {
		return
	}
	if err := m.pinProxyPeer(ctx, accountID, peerKey, pool); err != nil {
		log.WithContext(ctx).Errorf("embedded proxy peer of cluster %s keeps a random address: %v", cluster, err)
	}
}

func (m *managerImpl) pinProxyPeer(ctx context.Context, accountID, peerKey string, pool proxypool.Pool) error {
	peerID, err := m.store.GetPeerIDByKey(ctx, store.LockingStrengthNone, peerKey)
	if err != nil {
		return fmt.Errorf("look up proxy peer: %w", err)
	}

	var errs []error
	for _, v6 := range []bool{false, true} {
		prefix := pool.Prefix(v6)
		if !prefix.IsValid() {
			continue
		}
		if err := m.pinProxyPeerFamily(ctx, accountID, peerID, pool.Cluster, prefix, v6); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *managerImpl) pinProxyPeerFamily(ctx context.Context, accountID, peerID, cluster string, prefix netip.Prefix, v6 bool) error {
	var lastErr error
	for attempt := 0; attempt < pinAttempts; attempt++ {
		p, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
		if err != nil {
			return fmt.Errorf("get proxy peer %s: %w", peerID, err)
		}
		if !p.ProxyMeta.Embedded || p.ProxyMeta.Cluster != cluster {
			return fmt.Errorf("peer %s is not an embedded proxy peer of cluster %s", p.ID, cluster)
		}
		current := p.IP
		if v6 {
			current = p.IPv6
			if !current.IsValid() {
				return fmt.Errorf("pool %s configured, but the peer has no IPv6 address (IPv6 not enabled for the account)", prefix)
			}
		}
		if prefix.Contains(current) {
			return nil
		}

		addr, err := m.chooseProxyPoolAddr(ctx, accountID, p, prefix, v6)
		if err != nil {
			return err
		}
		if v6 {
			err = m.accountManager.UpdatePeerIPv6(ctx, accountID, activity.SystemInitiator, p.ID, addr)
		} else {
			err = m.accountManager.UpdatePeerIP(ctx, accountID, activity.SystemInitiator, p.ID, addr)
		}
		if err == nil {
			log.WithContext(ctx).Infof("embedded proxy peer %s of cluster %s moved from %s to %s (pool %s)", p.ID, cluster, current, addr, prefix)
			return nil
		}
		// Most likely another proxy registered at the same moment and took addr.
		lastErr = fmt.Errorf("set %s: %w", addr, err)
	}
	return lastErr
}

// chooseProxyPoolAddr returns the lowest free address of prefix. When none is
// free it deletes the longest-disconnected proxy peer of the same cluster in
// the pool and returns its address.
func (m *managerImpl) chooseProxyPoolAddr(ctx context.Context, accountID string, self *peer.Peer, prefix netip.Prefix, v6 bool) (netip.Addr, error) {
	var accountPrefix netip.Prefix
	if !v6 {
		network, err := m.store.GetAccountNetwork(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("get account network: %w", err)
		}
		accountPrefix, err = netip.ParsePrefix(network.Net.String())
		if err != nil {
			return netip.Addr{}, fmt.Errorf("parse account network: %w", err)
		}
		if !accountPrefix.Masked().Contains(prefix.Addr()) || accountPrefix.Bits() > prefix.Bits() {
			return netip.Addr{}, fmt.Errorf("pool %s is outside the account network %s", prefix, accountPrefix.Masked())
		}
	}

	var stale *peer.Peer
	var connected, foreign int
	for _, addr := range proxypool.Addrs(prefix) {
		if !v6 && types.IsReservedPeerIP(accountPrefix, addr) {
			continue
		}
		holder, err := m.store.GetPeerByIP(ctx, store.LockingStrengthNone, accountID, net.IP(addr.AsSlice()))
		if err != nil {
			if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
				return addr, nil
			}
			return netip.Addr{}, fmt.Errorf("look up holder of %s: %w", addr, err)
		}
		switch {
		case holder.ID == self.ID:
			return addr, nil
		case !holder.ProxyMeta.Embedded || holder.ProxyMeta.Cluster != self.ProxyMeta.Cluster:
			foreign++
			log.WithContext(ctx).Warnf("address %s of the proxy pool %s (cluster %s) is used by peer %s (%s); give that peer another address",
				addr, prefix, self.ProxyMeta.Cluster, holder.ID, holder.Name)
		case holder.Status != nil && holder.Status.Connected:
			connected++
		case stale == nil || holder.Status == nil || stale.Status == nil || holder.Status.LastSeen.Before(stale.Status.LastSeen):
			stale = holder
		}
	}

	if stale == nil {
		return netip.Addr{}, fmt.Errorf("pool %s is full (%d connected proxy peers, %d other peers)", prefix, connected, foreign)
	}
	addr := stale.IP
	if v6 {
		addr = stale.IPv6
	}
	log.WithContext(ctx).Infof("pool %s is full; deleting disconnected proxy peer %s of cluster %s to reuse %s", prefix, stale.ID, self.ProxyMeta.Cluster, addr)
	if err := m.DeletePeers(ctx, accountID, []string{stale.ID}, activity.SystemInitiator, false); err != nil {
		return netip.Addr{}, fmt.Errorf("delete disconnected proxy peer %s: %w", stale.ID, err)
	}
	return addr, nil
}
