package proxypool

// [custom] Tests for the reverse-proxy peer address pools.

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/status"
)

func TestParse(t *testing.T) {
	cfg, err := Parse(" a.example.com = 100.64.0.4/30 , a.example.com=fd00:1234::4/126,,b.example.com=100.64.1.9 , c.example.com=::ffff:100.64.2.1")
	require.NoError(t, err)
	assert.Equal(t, []string{"a.example.com", "b.example.com", "c.example.com"}, cfg.Clusters())

	a, ok := cfg.For("a.example.com")
	require.True(t, ok)
	assert.Equal(t, netip.MustParsePrefix("100.64.0.4/30"), a.V4)
	assert.Equal(t, netip.MustParsePrefix("fd00:1234::4/126"), a.V6)
	b, _ := cfg.For("b.example.com")
	assert.Equal(t, netip.MustParsePrefix("100.64.1.9/32"), b.V4)
	assert.False(t, b.V6.IsValid())
	c, _ := cfg.For("c.example.com")
	assert.Equal(t, netip.MustParsePrefix("100.64.2.1/32"), c.V4)

	empty, err := Parse("")
	require.NoError(t, err)
	assert.Empty(t, empty.Clusters())
}

func TestParseErrors(t *testing.T) {
	for value, want := range map[string]string{
		"100.64.0.4/30":                     "want <cluster>=",
		"=100.64.0.4/30":                    "want <cluster>=",
		"a=":                                "want <cluster>=",
		"a=nope":                            "ParseAddr",
		"a=100.64.0.5/30":                   "did you mean 100.64.0.4/30",
		"a=100.64.0.0/23":                   "too large, at most /24",
		"a=fd00::/119":                      "too large, at most /120",
		"a=fe80::1%eth0":                    "zone",
		"a=::ffff:100.64.0.4/126":           "plain IPv4",
		"a=100.64.0.4/30,a=100.64.0.8/30":   "more than one IPv4 pool",
		"a=fd00::4/126,a=fd00::8/126":       "more than one IPv6 pool",
		"a=100.64.0.4/30,b=100.64.0.6":      "overlap",
		"a=100.64.0.0/24,b=100.64.0.128/25": "overlap",
		"a=fd00::/120,b=fd00::10/124":       "overlap",
		"a=100.64.0.4/30,a=fd00::4/126,b=100.64.0.4/31": "overlap",
	} {
		_, err := Parse(value)
		if assert.Error(t, err, value) {
			assert.Contains(t, err.Error(), want, value)
		}
	}
}

func TestClusterOfAndReserved(t *testing.T) {
	defer Set(MustParse("a=100.64.0.4/30,a=fd00::4/126,b=100.64.0.9"))()

	for addr, want := range map[string]string{
		"100.64.0.4": "a", "100.64.0.7": "a", "fd00::5": "a", "100.64.0.9": "b",
		"100.64.0.3": "", "100.64.0.8": "", "fd00::8": "", "::ffff:100.64.0.5": "a",
	} {
		got, ok := Current().ClusterOf(netip.MustParseAddr(addr))
		assert.Equal(t, want, got, addr)
		assert.Equal(t, want != "", ok, addr)
		assert.Equal(t, want != "", Reserved(netip.MustParseAddr(addr)), addr)
	}

	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("100.64.0.4"), netip.MustParseAddr("100.64.0.5"),
		netip.MustParseAddr("100.64.0.6"), netip.MustParseAddr("100.64.0.7"),
		netip.MustParseAddr("100.64.0.9"),
	}, ReservedV4())
}

func TestAddrs(t *testing.T) {
	assert.Len(t, Addrs(netip.MustParsePrefix("100.64.0.0/24")), 256)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("fd00::4"), netip.MustParseAddr("fd00::5")}, Addrs(netip.MustParsePrefix("fd00::4/127")))
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("255.255.255.255")}, Addrs(netip.MustParsePrefix("255.255.255.255/32")))
	assert.Nil(t, Addrs(netip.Prefix{}))
}

func TestAvoid(t *testing.T) {
	defer Set(MustParse("a=100.64.0.4/30"))()

	free := netip.MustParseAddr("100.64.9.9")
	assert.Equal(t, free, Avoid(free, func() (netip.Addr, error) { t.Fatal("not called for a free address"); return netip.Addr{}, nil }))

	seq := []netip.Addr{netip.MustParseAddr("100.64.0.6"), netip.MustParseAddr("100.64.0.7"), free}
	got := Avoid(netip.MustParseAddr("100.64.0.4"), func() (netip.Addr, error) {
		next := seq[0]
		seq = seq[1:]
		return next, nil
	})
	assert.Equal(t, free, got)

	// A failing generator leaves the address as it is (the caller's collision handling takes over).
	reserved := netip.MustParseAddr("100.64.0.5")
	assert.Equal(t, reserved, Avoid(reserved, func() (netip.Addr, error) { return netip.Addr{}, errors.New("boom") }))
}

func TestCheckAssign(t *testing.T) {
	defer Set(MustParse("a=100.64.0.4/30,a=fd00::4/126,b=100.64.0.9"))()

	assert.NoError(t, CheckAssign(false, "", netip.MustParseAddr("100.64.0.3")), "outside every pool")
	assert.NoError(t, CheckAssign(true, "a", netip.MustParseAddr("100.64.0.5")), "proxy of the pool's cluster")
	assert.NoError(t, CheckAssign(true, "a", netip.MustParseAddr("fd00::6")), "proxy of the pool's cluster, IPv6")

	for _, tc := range []struct {
		proxy   bool
		cluster string
		addr    string
	}{
		{false, "", "100.64.0.5"},
		{false, "", "fd00::7"},
		{true, "b", "100.64.0.5"},
		{true, "a", "100.64.0.9"},
	} {
		err := CheckAssign(tc.proxy, tc.cluster, netip.MustParseAddr(tc.addr))
		require.Error(t, err, tc)
		s, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.InvalidArgument, s.Type())
		assert.Contains(t, err.Error(), "reserved for the reverse proxy peers of cluster")
	}
}

func TestSetNilRestores(t *testing.T) {
	restore := Set(MustParse("a=100.64.0.4/30"))
	inner := Set(nil)
	assert.False(t, Reserved(netip.MustParseAddr("100.64.0.4")))
	inner()
	assert.True(t, Reserved(netip.MustParseAddr("100.64.0.4")))
	restore()
}
