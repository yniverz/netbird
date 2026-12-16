package networkmap

// [custom] private service alias

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proxydnsnames"
)

func aliasA(name, ip string) nmdata.SimpleRecord {
	return nmdata.SimpleRecord{Name: name, Type: int(dns.TypeA), Class: "IN", TTL: 5, RData: ip}
}

func aliasCNAME(name, target string) nmdata.SimpleRecord {
	return nmdata.SimpleRecord{Name: name, Type: int(dns.TypeCNAME), Class: "IN", TTL: 5, RData: target}
}

func TestAliasPrivateServiceZones_GeneratedTargetsStayInTheZone(t *testing.T) {
	zones := []nmdata.CustomZone{{
		Domain:           "example.com.",
		NonAuthoritative: true,
		Records: []nmdata.SimpleRecord{
			aliasA("one.example.com.", "100.90.0.5"),
			aliasA("two.example.com.", "100.90.0.5"),
			aliasA("ha.example.com.", "100.90.0.5"),
			aliasA("ha.example.com.", "100.90.0.6"),
		},
	}}

	got := aliasPrivateServiceZonesWith(zones, nil, nil)

	single := privateAliasTarget([]nmdata.SimpleRecord{aliasA("", "100.90.0.5")}, "example.com.")
	pair := privateAliasTarget([]nmdata.SimpleRecord{aliasA("", "100.90.0.6"), aliasA("", "100.90.0.5")}, "example.com.")
	require.NotEqual(t, single, pair)
	assert.Regexp(t, `^[0-9a-f]{10}\.nb-proxy\.example\.com\.$`, single)

	require.Len(t, got, 1)
	assert.Equal(t, []nmdata.SimpleRecord{
		aliasCNAME("one.example.com.", single),
		aliasA(single, "100.90.0.5"),
		aliasCNAME("two.example.com.", single),
		aliasCNAME("ha.example.com.", pair),
		aliasA(pair, "100.90.0.5"),
		aliasA(pair, "100.90.0.6"),
	}, got[0].Records)
	assert.True(t, got[0].NonAuthoritative)
	assert.Equal(t, "example.com.", got[0].Domain)
}

func TestAliasPrivateServiceZones_ConfiguredClusterNameIsItsOwnZone(t *testing.T) {
	zones := []nmdata.CustomZone{
		{Domain: "example.com.", NonAuthoritative: true, SearchDomainDisabled: true, Records: []nmdata.SimpleRecord{
			aliasA("app.example.com.", "100.90.0.5"),
			aliasA("site.example.com.", "100.90.9.1"),
			aliasA("site.example.com.", "100.90.9.2"),
		}},
		{Domain: "sub.example.com.", NonAuthoritative: true, SearchDomainDisabled: true, Records: []nmdata.SimpleRecord{
			aliasA("x.sub.example.com.", "100.90.0.5"),
		}},
	}
	clusterByAddr := map[string]string{
		"100.90.0.5": "stg0.proxy.example.com",
		"100.90.9.1": "wtd0.proxy.example.com",
		"100.90.9.2": "wtd0.proxy.example.com",
	}
	names := proxydnsnames.Names{
		"stg0.proxy.example.com": "stg0.proxy.mesh.example.net",
		"wtd0.proxy.example.com": "wtd0.proxy.mesh.example.net",
	}

	got := aliasPrivateServiceZonesWith(zones, clusterByAddr, names)

	require.Len(t, got, 4, "two service zones + one zone per configured cluster name")
	assert.Equal(t, []nmdata.SimpleRecord{
		aliasCNAME("app.example.com.", "stg0.proxy.mesh.example.net."),
		aliasCNAME("site.example.com.", "wtd0.proxy.mesh.example.net."),
	}, got[0].Records)
	assert.Equal(t, []nmdata.SimpleRecord{
		aliasCNAME("x.sub.example.com.", "stg0.proxy.mesh.example.net."),
	}, got[1].Records)
	assert.Equal(t, nmdata.CustomZone{
		Domain: "stg0.proxy.mesh.example.net.", NonAuthoritative: true, SearchDomainDisabled: true,
		Records: []nmdata.SimpleRecord{aliasA("stg0.proxy.mesh.example.net.", "100.90.0.5")},
	}, got[2], "one record set even when two zones use the cluster")
	assert.Equal(t, nmdata.CustomZone{
		Domain: "wtd0.proxy.mesh.example.net.", NonAuthoritative: true, SearchDomainDisabled: true,
		Records: []nmdata.SimpleRecord{
			aliasA("wtd0.proxy.mesh.example.net.", "100.90.9.1"),
			aliasA("wtd0.proxy.mesh.example.net.", "100.90.9.2"),
		},
	}, got[3], "every connected instance of a cluster")
}

func TestAliasPrivateServiceZones_UnconfiguredOrMixedClusterFallsBack(t *testing.T) {
	zones := []nmdata.CustomZone{{Domain: "example.com.", Records: []nmdata.SimpleRecord{
		aliasA("ka.example.com.", "100.90.1.1"),
	}}}
	got := aliasPrivateServiceZonesWith(zones, map[string]string{"100.90.1.1": "ka0.proxy.example.com"},
		proxydnsnames.Names{"stg0.proxy.example.com": "stg0.proxy.mesh.example.net"})
	require.Len(t, got, 1)
	assert.Regexp(t, `^[0-9a-f]{10}\.nb-proxy\.example\.com\.$`, got[0].Records[0].RData)
}

func TestAliasPrivateServiceZones_KeepsOtherTypesAndEmptyZones(t *testing.T) {
	txt := nmdata.SimpleRecord{Name: "x.example.com.", Type: int(dns.TypeTXT), Class: "IN", TTL: 5, RData: "\"v\""}
	zone := nmdata.CustomZone{Domain: "example.com", Records: []nmdata.SimpleRecord{txt}}
	assert.Equal(t, []nmdata.CustomZone{zone}, aliasPrivateServiceZonesWith([]nmdata.CustomZone{zone}, nil, nil))

	empty := nmdata.CustomZone{Domain: "example.com"}
	assert.Equal(t, []nmdata.CustomZone{empty}, aliasPrivateServiceZonesWith([]nmdata.CustomZone{empty}, nil, nil))
}
