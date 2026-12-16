package local

// [custom] private service alias: what clients answer for a private service
// whose apex also has a user zone with a wildcard CNAME (management side in
// shared/management/networkmap/custom_private_alias.go).

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/dns/test"
	nbdns "github.com/netbirdio/netbird/dns"
)

func privateAliasQuery(t *testing.T, r *Resolver, name string, qtype uint16) *dns.Msg {
	t.Helper()
	var resp *dns.Msg
	r.ServeDNS(&test.MockResponseWriter{WriteMsgFunc: func(m *dns.Msg) error { resp = m; return nil }},
		new(dns.Msg).SetQuestion(name, qtype))
	require.NotNil(t, resp, "no response for %s %s", name, dns.TypeToString[qtype])
	return resp
}

func privateAliasUserZones() []nbdns.CustomZone {
	return []nbdns.CustomZone{
		{Domain: "example.com.", NonAuthoritative: true, Records: []nbdns.SimpleRecord{
			{Name: "*.example.com.", Type: int(dns.TypeCNAME), Class: nbdns.DefaultClass, TTL: 300, RData: "host.mesh.example.net."},
		}},
		{Domain: "mesh.example.net.", NonAuthoritative: true, Records: []nbdns.SimpleRecord{
			{Name: "host.mesh.example.net.", Type: int(dns.TypeA), Class: nbdns.DefaultClass, TTL: 300, RData: "100.90.0.10"},
		}},
	}
}

// The upstream shape (A only) answers AAAA with the user zone's wildcard CNAME:
// the two answers for one name disagree. This documents why the alias exists.
func TestPrivateAlias_AOnlyRecordLeaksWildcardOnAAAA(t *testing.T) {
	r := NewResolver()
	r.Update(append(privateAliasUserZones(), nbdns.CustomZone{
		Domain: "example.com.", NonAuthoritative: true, SearchDomainDisabled: true,
		Records: []nbdns.SimpleRecord{
			{Name: "svc.example.com.", Type: int(dns.TypeA), Class: nbdns.DefaultClass, TTL: 5, RData: "100.90.0.5"},
		},
	}))

	a := privateAliasQuery(t, r, "svc.example.com.", dns.TypeA)
	require.Len(t, a.Answer, 1)
	assert.Equal(t, "100.90.0.5", a.Answer[0].(*dns.A).A.String())

	aaaa := privateAliasQuery(t, r, "svc.example.com.", dns.TypeAAAA)
	require.NotEmpty(t, aaaa.Answer)
	assert.Equal(t, "host.mesh.example.net.", aaaa.Answer[0].(*dns.CNAME).Target)
}

func TestPrivateAlias_CNAMEToTargetAnswersConsistently(t *testing.T) {
	const target = "0123456789.nb-proxy.example.com."
	r := NewResolver()
	r.Update(append(privateAliasUserZones(), nbdns.CustomZone{
		Domain: "example.com.", NonAuthoritative: true, SearchDomainDisabled: true,
		Records: []nbdns.SimpleRecord{
			{Name: "svc.example.com.", Type: int(dns.TypeCNAME), Class: nbdns.DefaultClass, TTL: 5, RData: target},
			{Name: target, Type: int(dns.TypeA), Class: nbdns.DefaultClass, TTL: 5, RData: "100.90.0.5"},
		},
	}))

	a := privateAliasQuery(t, r, "svc.example.com.", dns.TypeA)
	assert.Equal(t, dns.RcodeSuccess, a.Rcode)
	require.Len(t, a.Answer, 2)
	assert.Equal(t, target, a.Answer[0].(*dns.CNAME).Target)
	assert.Equal(t, "100.90.0.5", a.Answer[1].(*dns.A).A.String())

	aaaa := privateAliasQuery(t, r, "svc.example.com.", dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, aaaa.Rcode, "NODATA, not NXDOMAIN or fall-through")
	require.Len(t, aaaa.Answer, 1)
	assert.Equal(t, target, aaaa.Answer[0].(*dns.CNAME).Target)

	direct := privateAliasQuery(t, r, target, dns.TypeA)
	require.Len(t, direct.Answer, 1)
	assert.Equal(t, "100.90.0.5", direct.Answer[0].(*dns.A).A.String())

	// macOS also asks for the target's AAAA itself: NODATA, not the wildcard
	directAAAA := privateAliasQuery(t, r, target, dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, directAAAA.Rcode)
	assert.Empty(t, directAAAA.Answer, "target AAAA must not fall into the apex wildcard")

	// other names under the apex still get the user zone's wildcard
	other := privateAliasQuery(t, r, "other.example.com.", dns.TypeA)
	require.NotEmpty(t, other.Answer)
	assert.Equal(t, "host.mesh.example.net.", other.Answer[0].(*dns.CNAME).Target)
}

// A configured cluster name arrives as a zone of its own; even a wildcard in
// the zone above it must not answer its AAAA.
func TestPrivateAlias_ConfiguredClusterNameAnswersConsistently(t *testing.T) {
	const target = "stg0.proxy.mesh.example.net."
	r := NewResolver()
	r.Update(append(privateAliasUserZones(),
		nbdns.CustomZone{Domain: "example.net.", NonAuthoritative: true, Records: []nbdns.SimpleRecord{
			{Name: "*.mesh.example.net.", Type: int(dns.TypeCNAME), Class: nbdns.DefaultClass, TTL: 300, RData: "host.mesh.example.net."},
		}},
		nbdns.CustomZone{Domain: "example.com.", NonAuthoritative: true, SearchDomainDisabled: true, Records: []nbdns.SimpleRecord{
			{Name: "svc.example.com.", Type: int(dns.TypeCNAME), Class: nbdns.DefaultClass, TTL: 5, RData: target},
		}},
		nbdns.CustomZone{Domain: target, NonAuthoritative: true, SearchDomainDisabled: true, Records: []nbdns.SimpleRecord{
			{Name: target, Type: int(dns.TypeA), Class: nbdns.DefaultClass, TTL: 5, RData: "100.90.0.5"},
		}},
	))

	a := privateAliasQuery(t, r, "svc.example.com.", dns.TypeA)
	require.Len(t, a.Answer, 2)
	assert.Equal(t, target, a.Answer[0].(*dns.CNAME).Target)
	assert.Equal(t, "100.90.0.5", a.Answer[1].(*dns.A).A.String())

	aaaa := privateAliasQuery(t, r, "svc.example.com.", dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, aaaa.Rcode)
	require.Len(t, aaaa.Answer, 1)
	assert.Equal(t, target, aaaa.Answer[0].(*dns.CNAME).Target)

	directAAAA := privateAliasQuery(t, r, target, dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, directAAAA.Rcode)
	assert.Empty(t, directAAAA.Answer, "*.mesh.example.net is two labels up and must not answer")

	https := privateAliasQuery(t, r, target, dns.TypeHTTPS)
	assert.Empty(t, https.Answer, "other types end in NODATA too")
}
