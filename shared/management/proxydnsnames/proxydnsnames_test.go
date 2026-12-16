package proxydnsnames

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	names, errs := Parse(" stg0.proxy.example.com=STG0.proxy.mesh.example.net. , wtd0.proxy.example.com=wtd0.proxy.mesh.example.net")
	require.Empty(t, errs)
	assert.Equal(t, Names{
		"stg0.proxy.example.com": "stg0.proxy.mesh.example.net",
		"wtd0.proxy.example.com": "wtd0.proxy.mesh.example.net",
	}, names)

	names, errs = Parse("")
	assert.Empty(t, errs)
	assert.Empty(t, names)
}

func TestParse_InvalidEntriesAreSkipped(t *testing.T) {
	names, errs := Parse("a.example.com=a.mesh.example.net,nameonly,b.example.com=,c.example.com=single," +
		"d.example.com=*.mesh.example.net,a.example.com=other.example.net,e.example.com=a.mesh.example.net")
	assert.Len(t, errs, 6)
	assert.Equal(t, Names{"a.example.com": "a.mesh.example.net"}, names, "the valid entry survives")
}

func TestCheckRecordName(t *testing.T) {
	names := Names{"stg0.proxy.example.com": "stg0.proxy.mesh.example.net"}

	err := names.CheckRecordName("stg0.proxy.mesh.example.net")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reserved")
	assert.Contains(t, err.Error(), "stg0.proxy.example.com")

	require.Error(t, names.CheckRecordName("STG0.proxy.mesh.example.net."), "case and trailing dot do not matter")

	err = names.CheckRecordName("*.proxy.mesh.example.net")
	require.Error(t, err, "the wildcard above the name would answer its AAAA")
	assert.Contains(t, err.Error(), "shadow")

	assert.NoError(t, names.CheckRecordName("host.mesh.example.net"))
	assert.NoError(t, names.CheckRecordName("x.stg0.proxy.mesh.example.net"))
	assert.NoError(t, names.CheckRecordName("*.mesh.example.net"))
	assert.NoError(t, Names{}.CheckRecordName("stg0.proxy.mesh.example.net"))
}
