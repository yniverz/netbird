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
// service name becomes a CNAME to one synthesised name per proxy address set,
// and only that target carries the address records. Every question type for
// the service name now hits the exact CNAME; AAAA ends in NODATA at the target.

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// privateAliasParentLabel is the label between the target's hash and the apex.
// The target sits under the zone apex, so a client that queries it directly
// still lands in the same local zone; it sits two labels down because the
// client's CNAME fallback swaps the first label for `*`: one label below the
// apex a user wildcard `*.<apex>` would answer the target's AAAA again.
const privateAliasParentLabel = "nb-proxy"

// aliasPrivateServiceZones applies aliasPrivateServiceZone to every zone.
func aliasPrivateServiceZones(zones []nmdata.CustomZone) []nmdata.CustomZone {
	for i := range zones {
		zones[i] = aliasPrivateServiceZone(zones[i])
	}
	return zones
}

// aliasPrivateServiceZone rewrites the address records of each name into a
// CNAME to a target named after the sorted address set, plus that target's
// address records (once per target). Records of other types stay as they are.
func aliasPrivateServiceZone(zone nmdata.CustomZone) nmdata.CustomZone {
	if len(zone.Records) == 0 {
		return zone
	}
	apex := strings.ToLower(dns.Fqdn(zone.Domain))

	type nameRecords struct {
		name  string
		addrs []nmdata.SimpleRecord
	}
	var order []string
	byName := map[string]*nameRecords{}
	var others []nmdata.SimpleRecord

	for _, r := range zone.Records {
		if r.Type != int(dns.TypeA) && r.Type != int(dns.TypeAAAA) {
			others = append(others, r)
			continue
		}
		key := strings.ToLower(dns.Fqdn(r.Name))
		nr, ok := byName[key]
		if !ok {
			nr = &nameRecords{name: r.Name}
			byName[key] = nr
			order = append(order, key)
		}
		nr.addrs = append(nr.addrs, r)
	}
	if len(order) == 0 {
		return zone
	}

	out := make([]nmdata.SimpleRecord, 0, len(zone.Records)+len(order))
	emittedTargets := map[string]struct{}{}
	for _, key := range order {
		nr := byName[key]
		target := privateAliasTarget(nr.addrs, apex)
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
		if _, done := emittedTargets[target]; done {
			continue
		}
		emittedTargets[target] = struct{}{}
		seen := map[string]struct{}{}
		for _, r := range nr.addrs {
			k := r.RData + "/" + dns.Type(r.Type).String()
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			r.Name = target
			out = append(out, r)
		}
	}
	zone.Records = append(out, others...)
	return zone
}

// privateAliasTarget names the target after the address set, so services of
// the same proxy cluster share one target and a new proxy address gives a new
// name (records carry a short TTL anyway).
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
