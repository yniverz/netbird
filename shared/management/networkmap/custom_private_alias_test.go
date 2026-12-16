package networkmap

// [custom] private service alias

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func TestAliasPrivateServiceZone_ServicesOfOneProxyShareOneTarget(t *testing.T) {
	a := func(name, ip string) nmdata.SimpleRecord {
		return nmdata.SimpleRecord{Name: name, Type: int(dns.TypeA), Class: "IN", TTL: 5, RData: ip}
	}
	zone := nmdata.CustomZone{
		Domain:           "example.com.",
		NonAuthoritative: true,
		Records: []nmdata.SimpleRecord{
			a("one.example.com.", "100.90.0.5"),
			a("two.example.com.", "100.90.0.5"),
			a("ha.example.com.", "100.90.0.5"),
			a("ha.example.com.", "100.90.0.6"),
		},
	}

	got := aliasPrivateServiceZone(zone)

	single := privateAliasTarget([]nmdata.SimpleRecord{a("", "100.90.0.5")}, "example.com.")
	pair := privateAliasTarget([]nmdata.SimpleRecord{a("", "100.90.0.6"), a("", "100.90.0.5")}, "example.com.")
	require.NotEqual(t, single, pair)
	assert.Regexp(t, `^[0-9a-f]{10}\.nb-proxy\.example\.com\.$`, single)

	cname := func(name, target string) nmdata.SimpleRecord {
		return nmdata.SimpleRecord{Name: name, Type: int(dns.TypeCNAME), Class: "IN", TTL: 5, RData: target}
	}
	assert.Equal(t, []nmdata.SimpleRecord{
		cname("one.example.com.", single),
		a(single, "100.90.0.5"),
		cname("two.example.com.", single),
		cname("ha.example.com.", pair),
		a(pair, "100.90.0.5"),
		a(pair, "100.90.0.6"),
	}, got.Records)
	assert.True(t, got.NonAuthoritative)
	assert.Equal(t, "example.com.", got.Domain)
}

func TestAliasPrivateServiceZone_KeepsOtherTypesAndEmptyZones(t *testing.T) {
	txt := nmdata.SimpleRecord{Name: "x.example.com.", Type: int(dns.TypeTXT), Class: "IN", TTL: 5, RData: "\"v\""}
	zone := nmdata.CustomZone{Domain: "example.com", Records: []nmdata.SimpleRecord{txt}}
	assert.Equal(t, zone, aliasPrivateServiceZone(zone))

	empty := nmdata.CustomZone{Domain: "example.com"}
	assert.Equal(t, empty, aliasPrivateServiceZone(empty))
}
