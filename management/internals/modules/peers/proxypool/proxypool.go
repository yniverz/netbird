// Package proxypool holds the overlay address pools reserved for embedded
// reverse-proxy peers. [custom] – not part of upstream NetBird.
//
// Every reverse-proxy start registers a new ephemeral peer. NB_PROXY_PEER_IPS on
// the management server gives each proxy cluster its own address pool, so
// services can trust a cluster by one address range:
//
//	NB_PROXY_PEER_IPS=proxy.example.com=100.64.0.4/30,proxy.example.com=fd00:1234::4/126
//
// Entries are comma separated "<cluster>=<prefix or address>", at most one IPv4
// and one IPv6 pool per cluster; a single address is a pool of one. The cluster
// is the proxy's NB_PROXY_DOMAIN. Pools must be network addresses (100.64.0.4/30,
// not 100.64.0.5/30), at most /24 (IPv4) or /120 (IPv6) large, and must not
// overlap.
//
// A pool is reserved: no other peer gets an address from it, neither randomly
// nor through a manual IP change. An invalid NB_PROXY_PEER_IPS stops the
// server, so a typo never silently drops the reservation.
package proxypool

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync/atomic"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/management/status"
)

// Env is the environment variable read by the management server.
const Env = "NB_PROXY_PEER_IPS"

const (
	minBitsV4 = 24
	minBitsV6 = 120
)

// Pool is the address pool of one cluster; an invalid prefix means unset.
type Pool struct {
	Cluster string
	V4      netip.Prefix
	V6      netip.Prefix
}

// Prefix returns the pool of the family of addr.
func (p Pool) Prefix(v6 bool) netip.Prefix {
	if v6 {
		return p.V6
	}
	return p.V4
}

func (p Pool) String() string {
	var parts []string
	for _, pr := range []netip.Prefix{p.V4, p.V6} {
		if pr.IsValid() {
			parts = append(parts, pr.String())
		}
	}
	return strings.Join(parts, ", ")
}

// Config is the parsed NB_PROXY_PEER_IPS.
type Config struct {
	pools map[string]Pool
}

var current atomic.Pointer[Config]

func init() {
	cfg, err := Parse(os.Getenv(Env))
	if err != nil {
		log.Fatalf("invalid %s: %v", Env, err)
	}
	current.Store(cfg)
	for _, c := range cfg.Clusters() {
		log.Infof("reverse proxy cluster %s: overlay address pool %s reserved for its proxy peers", c, cfg.pools[c])
	}
}

// Current returns the configuration read at startup (never nil).
func Current() *Config {
	return current.Load()
}

// Set replaces the configuration and returns a function restoring the previous
// one. For tests.
func Set(cfg *Config) (restore func()) {
	if cfg == nil {
		cfg = &Config{pools: map[string]Pool{}}
	}
	prev := current.Swap(cfg)
	return func() { current.Store(prev) }
}

// MustParse is Parse for tests and fixed values; it panics on error.
func MustParse(value string) *Config {
	cfg, err := Parse(value)
	if err != nil {
		panic(err)
	}
	return cfg
}

// Parse reads a NB_PROXY_PEER_IPS value. An empty value is an empty config.
func Parse(value string) (*Config, error) {
	cfg := &Config{pools: make(map[string]Pool)}
	type poolEntry struct {
		cluster string
		prefix  netip.Prefix
	}
	var all []poolEntry
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		cluster, text, ok := strings.Cut(entry, "=")
		cluster, text = strings.TrimSpace(cluster), strings.TrimSpace(text)
		if !ok || cluster == "" || text == "" {
			return nil, fmt.Errorf("entry %q: want <cluster>=<prefix or address>", entry)
		}
		prefix, err := parsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", entry, err)
		}

		pool := cfg.pools[cluster]
		pool.Cluster = cluster
		slot := &pool.V4
		if prefix.Addr().Is6() {
			slot = &pool.V6
		}
		if slot.IsValid() {
			return nil, fmt.Errorf("cluster %s: more than one %s pool", cluster, family(prefix))
		}
		*slot = prefix
		cfg.pools[cluster] = pool
		all = append(all, poolEntry{cluster: cluster, prefix: prefix})
	}

	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if all[i].prefix.Overlaps(all[j].prefix) {
				return nil, fmt.Errorf("pools %s (%s) and %s (%s) overlap", all[i].prefix, all[i].cluster, all[j].prefix, all[j].cluster)
			}
		}
	}
	return cfg, nil
}

func parsePrefix(text string) (netip.Prefix, error) {
	if !strings.Contains(text, "/") {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		if addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("address must not have a zone")
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("use the plain IPv4 form")
	}
	if prefix != prefix.Masked() {
		return netip.Prefix{}, fmt.Errorf("%s is not a network address, did you mean %s?", prefix, prefix.Masked())
	}
	limit := minBitsV4
	if prefix.Addr().Is6() {
		limit = minBitsV6
	}
	if prefix.Bits() < limit {
		return netip.Prefix{}, fmt.Errorf("%s is too large, at most /%d", prefix, limit)
	}
	return prefix, nil
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// Clusters returns the configured clusters, sorted.
func (c *Config) Clusters() []string {
	out := make([]string, 0, len(c.pools))
	for k := range c.pools {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// For returns the pool of cluster.
func (c *Config) For(cluster string) (Pool, bool) {
	p, ok := c.pools[cluster]
	return p, ok
}

// ClusterOf returns the cluster whose pool holds addr.
func (c *Config) ClusterOf(addr netip.Addr) (string, bool) {
	addr = addr.Unmap()
	for cluster, p := range c.pools {
		if p.Prefix(addr.Is6()).Contains(addr) {
			return cluster, true
		}
	}
	return "", false
}

// Reserved reports whether addr lies in any pool of the current configuration.
func Reserved(addr netip.Addr) bool {
	_, ok := Current().ClusterOf(addr)
	return ok
}

// ReservedV4 lists every IPv4 address of the current pools.
func ReservedV4() []netip.Addr {
	var out []netip.Addr
	for _, c := range Current().Clusters() {
		p, _ := Current().For(c)
		out = append(out, Addrs(p.V4)...)
	}
	return out
}

// Addrs lists the addresses of a pool in order (nil for an unset pool).
func Addrs(p netip.Prefix) []netip.Addr {
	if !p.IsValid() {
		return nil
	}
	var out []netip.Addr
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a)
		if !a.Next().IsValid() {
			break
		}
	}
	return out
}

// Avoid returns addr, or a replacement from next when addr lies in a pool.
// It is the hook for random peer address allocation.
func Avoid(addr netip.Addr, next func() (netip.Addr, error)) netip.Addr {
	for i := 0; i < 1000 && Reserved(addr); i++ {
		n, err := next()
		if err != nil {
			return addr
		}
		addr = n
	}
	return addr
}

// CheckAssign refuses addr for a peer that is not an embedded proxy peer of
// the cluster whose pool holds addr. It is the hook for manual IP changes.
func CheckAssign(embeddedProxy bool, proxyCluster string, addr netip.Addr) error {
	cluster, ok := Current().ClusterOf(addr)
	if !ok || (embeddedProxy && proxyCluster == cluster) {
		return nil
	}
	return status.Errorf(status.InvalidArgument, "IP %s is reserved for the reverse proxy peers of cluster %s (%s)", addr, cluster, Env)
}
