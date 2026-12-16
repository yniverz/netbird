package manager

// [custom] private service alias: names reserved by NB_PROXY_DNS_NAMES

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/zones"
	"github.com/netbirdio/netbird/management/internals/modules/zones/records"
	"github.com/netbirdio/netbird/shared/management/proxydnsnames"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestValidateRecordConflicts_ReservedProxyDNSName(t *testing.T) {
	defer proxydnsnames.Override(proxydnsnames.Names{"stg0.proxy.example.com": "stg0.proxy.mesh.example.net"})()
	zone := &zones.Zone{ID: "z", AccountID: "a", Domain: "mesh.example.net"}

	for _, name := range []string{"stg0.proxy.mesh.example.net", "*.proxy.mesh.example.net"} {
		rec := records.NewRecord("a", "z", name, records.RecordTypeA, "10.0.0.1", 300)
		// the check runs before any store access, so no store is needed
		err := validateRecordConflicts(context.Background(), nil, zone, rec)
		require.Error(t, err, name)
		s, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.InvalidArgument, s.Type(), name)
		assert.Contains(t, err.Error(), "stg0.proxy.example.com", "the message names the cluster")
	}
}
