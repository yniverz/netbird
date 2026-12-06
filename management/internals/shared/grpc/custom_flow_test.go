package grpc

// [custom] tests for flow logging config (custom_flow.go).

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/proto"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseFlowSettings(t *testing.T) {
	s, err := parseFlowSettings(envOf(nil))
	require.NoError(t, err)
	assert.Nil(t, s, "unset URL = feature off")

	_, err = parseFlowSettings(envOf(map[string]string{"NB_FLOW_URL": "http://10.0.0.1:7090"}))
	assert.Error(t, err, "secret required when enabled")

	s, err = parseFlowSettings(envOf(map[string]string{"NB_FLOW_URL": "http://10.0.0.1:7090", "NB_FLOW_ENABLED": "false"}))
	require.NoError(t, err, "no secret needed to send disabled")
	assert.False(t, s.enabled)

	s, err = parseFlowSettings(envOf(map[string]string{
		"NB_FLOW_URL": "http://10.0.0.1:7090", "NB_FLOW_SECRET": "0123456789abcdef",
		"NB_FLOW_GROUPS": " g1, g2 ,", "NB_FLOW_INTERVAL": "30s", "NB_FLOW_COUNTERS": "false",
	}))
	require.NoError(t, err)
	assert.True(t, s.enabled)
	assert.Len(t, s.groups, 2)
	assert.Equal(t, 30*time.Second, s.interval)
	assert.False(t, s.counters)

	for _, bad := range []map[string]string{
		{"NB_FLOW_URL": "10.0.0.1:7090"},
		{"NB_FLOW_URL": "ftp://x:1"},
		{"NB_FLOW_URL": "http://x:1", "NB_FLOW_SECRET": "0123456789abcdef", "NB_FLOW_INTERVAL": "5s"},
		{"NB_FLOW_URL": "http://x:1", "NB_FLOW_SECRET": "0123456789abcdef", "NB_FLOW_DNS": "maybe"},
	} {
		_, err := parseFlowSettings(envOf(bad))
		assert.Error(t, err, "%v", bad)
	}
}

func TestApplyFlowSettings(t *testing.T) {
	cfg := applyFlowSettings(nil, "p1", nil, &proto.NetbirdConfig{})
	assert.Nil(t, cfg.Flow, "feature off leaves the config alone")

	s, err := parseFlowSettings(envOf(map[string]string{
		"NB_FLOW_URL": "http://10.0.0.1:7090", "NB_FLOW_SECRET": "0123456789abcdef", "NB_FLOW_GROUPS": "g1",
	}))
	require.NoError(t, err)

	in := applyFlowSettings(s, "p1", []string{"x", "g1"}, &proto.NetbirdConfig{}).Flow
	require.NotNil(t, in)
	assert.True(t, in.Enabled)
	assert.True(t, in.Counters)
	assert.False(t, in.DnsCollection)
	assert.Equal(t, "p1", in.TokenPayload)
	assert.Equal(t, flowSignature([]byte("0123456789abcdef"), "p1"), in.TokenSignature)
	assert.Equal(t, time.Minute, in.Interval.AsDuration())

	out := applyFlowSettings(s, "p2", []string{"x"}, &proto.NetbirdConfig{}).Flow
	require.NotNil(t, out, "peers outside the groups get an explicit disable")
	assert.False(t, out.Enabled)
	assert.Empty(t, out.TokenSignature)
	assert.NotNil(t, out.Interval, "clients reject a config without interval")
}
