package networkmap

// [custom] private service alias
//
// A private service's name used to be answered with A records only, in a
// non-authoritative zone. Any question for that name without such a record
// (AAAA above all) then fell through the client's local resolver: its CNAME
// fallback (client/internal/dns/local lookupCNAMEChain) tries the zone's
// wildcard without checking that the name exists, so a user zone with
// `*.<apex>` CNAME answered AAAA with that CNAME while A pointed at the proxy.
// Clients that ask both at once (macOS, iOS) follow the CNAME and reach a
// different host than the proxy peer, which then refuses the private service.
//
// Fix on the server side, so every client version benefits: each private
// service name becomes a CNAME to its proxy cluster's DNS name, and only that
// name carries the address records. Every question type for the service name
// hits the exact CNAME; AAAA ends in NODATA at the target.
//
// The cluster's name comes from NB_PROXY_DNS_NAMES (package proxydnsnames) and
// is sent as a zone of its own, so clients ask NetBird for it. A cluster
// without a configured name gets <hash of its addresses>.nb-proxy.<apex>.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proxydnsnames"
)

// privateAliasParentLabel is the label between a generated target's hash and
// the apex. The target sits under the zone apex, so a client that queries it
// directly still lands in the same local zone; it sits two labels down because
// the client's CNAME fallback swaps the first label for `*`: one label below
// the apex a user wildcard `*.<apex>` would answer the target's AAAA again.
const privateAliasParentLabel = "nb-proxy"

// aliasPrivateServiceZones rewrites the peer's private-service zones with the
// configured cluster names.
func (nmd *NetworkMapData) aliasPrivateServiceZones(zones []nmdata.CustomZone) []nmdata.CustomZone {
	if len(zones) == 0 {
		return zones
	}
	return aliasPrivateServiceZonesWith(zones, nmd.proxyClusterByAddr(), proxydnsnames.Get())
}

// proxyClusterByAddr maps each connected proxy peer's address to its cluster.
func (nmd *NetworkMapData) proxyClusterByAddr() map[string]string {
	out := map[string]string{}
	for cluster, peers := range nmd.connectedProxyPeersByCluster() {
		for _, p := range peers {
			out[p.IP.String()] = cluster
			if p.IPv6.IsValid() {
				out[p.IPv6.String()] = cluster
			}
		}
	}
	return out
}

type privateAliasName struct {
	name  string
	addrs []nmdata.SimpleRecord
}

// aliasPrivateServiceZonesWith rewrites the address records of each name into a
// CNAME to a target plus that target's address records (once per target).
// Targets of configured clusters are appended as zones of their own; generated
// targets stay in the service's zone. Records of other types stay as they are.
func aliasPrivateServiceZonesWith(zones []nmdata.CustomZone, clusterByAddr map[string]string, names proxydnsnames.Names) []nmdata.CustomZone {
	emitted := map[string]struct{}{}
	var targetOrder []string
	targetZones := map[string]*nmdata.CustomZone{}

	for i, zone := range zones {
		if len(zone.Records) == 0 {
			continue
		}
		apex := strings.ToLower(dns.Fqdn(zone.Domain))

		var order []string
		byName := map[string]*privateAliasName{}
		var others []nmdata.SimpleRecord
		for _, r := range zone.Records {
			if r.Type != int(dns.TypeA) && r.Type != int(dns.TypeAAAA) {
				others = append(others, r)
				continue
			}
			key := strings.ToLower(dns.Fqdn(r.Name))
			nr, ok := byName[key]
			if !ok {
				nr = &privateAliasName{name: r.Name}
				byName[key] = nr
				order = append(order, key)
			}
			nr.addrs = append(nr.addrs, r)
		}
		if len(order) == 0 {
			continue
		}

		out := make([]nmdata.SimpleRecord, 0, len(zone.Records)+len(order))
		for _, key := range order {
			nr := byName[key]
			target, own := privateAliasTargetFor(nr.addrs, apex, clusterByAddr, names)
			ttl := nr.addrs[0].TTL
			for _, r := range nr.addrs[1:] {
				ttl = min(ttl, r.TTL)
			}
			out = append(out, nmdata.SimpleRecord{
				Name:  nr.name,
				Type:  int(dns.TypeCNAME),
				Class: nr.addrs[0].Class,
				TTL:   ttl,
				RData: target,
			})
			if _, done := emitted[target]; done {
				continue
			}
			emitted[target] = struct{}{}
			addrs := privateAliasTargetRecords(nr.addrs, target)
			if !own {
				out = append(out, addrs...)
				continue
			}
			tz, ok := targetZones[target]
			if !ok {
				tz = &nmdata.CustomZone{
					Domain:               target,
					NonAuthoritative:     zone.NonAuthoritative,
					SearchDomainDisabled: true,
				}
				targetZones[target] = tz
				targetOrder = append(targetOrder, target)
			}
			tz.Records = append(tz.Records, addrs...)
		}
		zones[i].Records = append(out, others...)
	}

	for _, t := range targetOrder {
		zones = append(zones, *targetZones[t])
	}
	return zones
}

// privateAliasTargetFor returns the configured name of the cluster all addrs
// belong to (own = true: sent as its own zone), else the generated name.
func privateAliasTargetFor(addrs []nmdata.SimpleRecord, apex string, clusterByAddr map[string]string, names proxydnsnames.Names) (string, bool) {
	cluster := ""
	for _, r := range addrs {
		c := clusterByAddr[normalizeAddr(r.RData)]
		if c == "" || (cluster != "" && c != cluster) {
			cluster = ""
			break
		}
		cluster = c
	}
	if cluster != "" {
		if name := names[strings.TrimSuffix(strings.ToLower(cluster), ".")]; name != "" {
			return dns.Fqdn(name), true
		}
	}
	return privateAliasTarget(addrs, apex), false
}

// privateAliasTargetRecords copies the address records onto target, once each.
func privateAliasTargetRecords(addrs []nmdata.SimpleRecord, target string) []nmdata.SimpleRecord {
	seen := map[string]struct{}{}
	out := make([]nmdata.SimpleRecord, 0, len(addrs))
	for _, r := range addrs {
		k := r.RData + "/" + dns.Type(r.Type).String()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		r.Name = target
		out = append(out, r)
	}
	return out
}

// privateAliasTarget names a generated target after the address set, so
// services of the same proxy cluster share one target and a new proxy address
// gives a new name (records carry a short TTL anyway).
func privateAliasTarget(addrs []nmdata.SimpleRecord, apex string) string {
	parts := make([]string, 0, len(addrs))
	for _, r := range addrs {
		parts = append(parts, dns.Type(r.Type).String()+"="+r.RData)
	}
	slices.Sort(parts)
	parts = slices.Compact(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:5]) + "." + privateAliasParentLabel + "." + apex
}

func normalizeAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}
