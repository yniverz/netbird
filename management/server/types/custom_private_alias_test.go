package types_test

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/dns"
)

// resolvePrivateAliases follows the fork's private service aliases ("[custom]
// private service alias"): every CNAME is replaced by the address records of its
// target, under the service's own name, and the targets' own records are dropped.
// The upstream tests, which expect address records on the service name, then check
// what a client resolves.
func resolvePrivateAliases(t *testing.T, zones []nbdns.CustomZone) []nbdns.CustomZone {
	t.Helper()
	addresses := map[string][]nbdns.SimpleRecord{}
	targets := map[string]bool{}
	for _, z := range zones {
		for _, r := range z.Records {
			if r.Type == int(dns.TypeCNAME) {
				targets[r.RData] = true
				continue
			}
			addresses[r.Name] = append(addresses[r.Name], r)
		}
	}
	for i := range zones {
		var records []nbdns.SimpleRecord
		for _, r := range zones[i].Records {
			if r.Type != int(dns.TypeCNAME) {
				if !targets[r.Name] {
					records = append(records, r)
				}
				continue
			}
			require.NotEmpty(t, addresses[r.RData], "alias %s must have a target with addresses", r.Name)
			for _, a := range addresses[r.RData] {
				a.Name = r.Name
				records = append(records, a)
			}
		}
		zones[i].Records = records
	}
	return zones
}
