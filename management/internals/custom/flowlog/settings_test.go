package flowlog

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeInner struct{}

func (fakeInner) GetExtraSettings(context.Context, string) (*types.ExtraSettings, error) {
	return &types.ExtraSettings{}, nil
}
func (fakeInner) UpdateExtraSettings(context.Context, string, string, *types.ExtraSettings) (bool, error) {
	return false, nil
}

func envFrom(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "store.db")), &gorm.Config{})
	require.NoError(t, err)
	return db
}

func newTestManager(t *testing.T, env map[string]string) *SettingsManager {
	t.Helper()
	e, err := ParseEnv(envFrom(env))
	require.NoError(t, err)
	m, err := NewSettingsManager(fakeInner{}, testDB(t), e)
	require.NoError(t, err)
	return m
}

func TestParseEnv(t *testing.T) {
	e, err := ParseEnv(envFrom(nil))
	require.NoError(t, err)
	assert.Empty(t, e.URL)
	assert.False(t, e.Defaults.Enabled, "no URL = off")
	assert.Equal(t, 60, e.Defaults.IntervalSeconds)
	assert.Equal(t, 7, e.Defaults.RetentionDays)
	assert.Equal(t, 365, e.Defaults.RollupDays)

	e, err = ParseEnv(envFrom(map[string]string{
		"NB_FLOW_URL": "https://mgmt.example.com:443", "NB_FLOW_GROUPS": "g1, g2", "NB_FLOW_INTERVAL": "30s",
		"NB_FLOW_COUNTERS": "false", "NB_FLOW_DNS": "true", "NB_FLOW_RETENTION_DAYS": "3",
	}))
	require.NoError(t, err)
	assert.True(t, e.Defaults.Enabled)
	assert.Equal(t, []string{"g1", "g2"}, e.Defaults.Groups)
	assert.Equal(t, 30, e.Defaults.IntervalSeconds)
	assert.False(t, e.Defaults.Counters)
	assert.True(t, e.Defaults.DNS)
	assert.Equal(t, 3, e.Defaults.RetentionDays)

	for _, bad := range []map[string]string{
		{"NB_FLOW_URL": "grpc://x"},
		{"NB_FLOW_URL": "https://x", "NB_FLOW_INTERVAL": "5s"},
		{"NB_FLOW_URL": "https://x", "NB_FLOW_ENABLED": "maybe"},
		{"NB_FLOW_ICMP_UNTIL": "tomorrow"},
	} {
		_, err := ParseEnv(envFrom(bad))
		assert.Error(t, err, bad)
	}
}

func TestSettingsManager_DefaultsSaveAndKeep(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t, map[string]string{"NB_FLOW_URL": "https://mgmt.example.com", "NB_FLOW_GROUPS": "g1"})

	e, err := m.GetExtraSettings(ctx, "acc")
	require.NoError(t, err)
	assert.True(t, e.FlowEnabled)
	assert.Equal(t, []string{"g1"}, e.FlowGroups)
	require.NotNil(t, e.FlowLog.IntervalSeconds)
	assert.Equal(t, 60, *e.FlowLog.IntervalSeconds)

	// An unrelated settings save sends the same values back: nothing is stored, env keeps applying.
	same := e.Copy()
	same.FlowLog = types.FlowLogSettings{}
	changed, err := m.UpdateExtraSettings(ctx, "acc", "u", same)
	require.NoError(t, err)
	assert.False(t, changed)
	var n int64
	require.NoError(t, m.db.Model(&settingsRecord{}).Count(&n).Error)
	assert.Zero(t, n)

	// Change the interval only; FlowLog fields not sent keep their value.
	req := e.Copy()
	iv := 30
	req.FlowLog = types.FlowLogSettings{IntervalSeconds: &iv}
	changed, err = m.UpdateExtraSettings(ctx, "acc", "u", req)
	require.NoError(t, err)
	assert.True(t, changed, "interval change must push new configs to peers")
	require.NotNil(t, req.FlowLog.RetentionDays, "request is filled with resolved values")
	assert.Equal(t, 7, *req.FlowLog.RetentionDays)

	got, err := m.Load(ctx, "acc")
	require.NoError(t, err)
	assert.Equal(t, 30, got.IntervalSeconds)
	assert.Equal(t, []string{"g1"}, got.Groups)

	// ICMP / retention changes are stored but don't need a peer update.
	req = req.Copy()
	icmp, ret := ICMPForever, 14
	req.FlowLog = types.FlowLogSettings{ICMPUntil: &icmp, RetentionDays: &ret}
	changed, err = m.UpdateExtraSettings(ctx, "acc", "u", req)
	require.NoError(t, err)
	assert.False(t, changed)
	got, _ = m.Load(ctx, "acc")
	assert.True(t, got.ICMPStored(time.Now()))
	assert.Equal(t, 14, got.RetentionDays)
	assert.Equal(t, 30, got.IntervalSeconds)

	// Invalid values are refused.
	bad := 5
	req = req.Copy()
	req.FlowLog = types.FlowLogSettings{IntervalSeconds: &bad}
	_, err = m.UpdateExtraSettings(ctx, "acc", "u", req)
	assert.Error(t, err)
}

func TestSettingsManager_KeyPersists(t *testing.T) {
	db := testDB(t)
	e, _ := ParseEnv(envFrom(map[string]string{"NB_FLOW_URL": "https://m"}))
	m1, err := NewSettingsManager(fakeInner{}, db, e)
	require.NoError(t, err)
	m2, err := NewSettingsManager(fakeInner{}, db, e)
	require.NoError(t, err)
	p, s := m1.signer.token("peer1", 60)
	id, err := m2.signer.verify("Bearer " + s + "." + p)
	require.NoError(t, err, "a restarted server verifies old tokens")
	assert.Equal(t, "peer1", id)
}

func TestToken(t *testing.T) {
	sg := newSigner([]byte("0123456789abcdef0123456789abcdef"))
	p, s := sg.token("peer1", 60)
	assert.Equal(t, "peer1.60", p)
	id, err := sg.verify("Bearer " + s + "." + p)
	require.NoError(t, err)
	assert.Equal(t, "peer1", id)

	_, p2 := sg.token("peer1", 30)
	assert.NotEqual(t, s, p2, "interval is part of the token")

	for _, bad := range []string{
		"", "Bearer", "Bearer " + s, "Bearer " + s + ".peer2.60", "Bearer x." + p, "Basic " + s + "." + p,
		"Bearer " + sg.mac("peer1") + ".peer1", // payload without interval
	} {
		_, err := sg.verify(bad)
		assert.Error(t, err, bad)
	}
}

func TestApplyFlowConfig(t *testing.T) {
	m := newTestManager(t, map[string]string{"NB_FLOW_URL": "https://mgmt.example.com:443"})
	setActive(m)
	t.Cleanup(func() { setActive(nil) })

	extra := &types.ExtraSettings{}
	s := m.env.Defaults
	s.Groups = []string{"g1"}
	s.IntervalSeconds = 45
	s.DNS = true
	s.ApplyTo(extra)

	cfg := ApplyFlowConfig("peer1", []string{"g1"}, &proto.NetbirdConfig{}, extra)
	require.NotNil(t, cfg.Flow)
	assert.True(t, cfg.Flow.Enabled)
	assert.Equal(t, "https://mgmt.example.com:443", cfg.Flow.Url)
	assert.Equal(t, 45*time.Second, cfg.Flow.Interval.AsDuration())
	assert.Equal(t, "peer1.45", cfg.Flow.TokenPayload)
	assert.True(t, cfg.Flow.DnsCollection)
	assert.True(t, cfg.Flow.Counters)
	id, err := m.signer.verify("Bearer " + cfg.Flow.TokenSignature + "." + cfg.Flow.TokenPayload)
	require.NoError(t, err)
	assert.Equal(t, "peer1", id)

	cfg = ApplyFlowConfig("peer2", []string{"other"}, &proto.NetbirdConfig{}, extra)
	assert.False(t, cfg.Flow.Enabled, "peer outside the groups gets an explicit disabled config")
	assert.Empty(t, cfg.Flow.TokenPayload)

	setActive(nil)
	cfg = ApplyFlowConfig("peer1", []string{"g1"}, &proto.NetbirdConfig{}, extra)
	assert.Nil(t, cfg.Flow, "no settings manager = upstream behaviour")
}

func TestAPIConversion(t *testing.T) {
	iv, ret := 30, 0
	req := &api.AccountExtraSettings{NetworkTrafficLogsEnabled: true, NetworkTrafficIntervalSeconds: &iv}
	ext := &types.ExtraSettings{FlowEnabled: true}
	require.NoError(t, ExtraFromAPI(req, ext))
	assert.Equal(t, 30, *ext.FlowLog.IntervalSeconds)
	assert.Nil(t, ext.FlowLog.RetentionDays)

	req.NetworkTrafficRetentionDays = &ret
	assert.Error(t, ExtraFromAPI(req, ext), "retention 0 is invalid")
	bad := "soon"
	req = &api.AccountExtraSettings{NetworkTrafficIcmpUntil: &bad}
	assert.Error(t, ExtraFromAPI(req, &types.ExtraSettings{}))

	full := &types.ExtraSettings{}
	Settings{IntervalSeconds: 60, RetentionDays: 7, RollupDays: 365, ICMPUntil: ""}.ApplyTo(full)
	resp := &api.AccountExtraSettings{}
	ExtraToAPI(full, resp)
	require.NotNil(t, resp.NetworkTrafficIntervalSeconds)
	assert.Equal(t, 60, *resp.NetworkTrafficIntervalSeconds)
	require.NotNil(t, resp.NetworkTrafficIcmpUntil)
	assert.Equal(t, "", *resp.NetworkTrafficIcmpUntil)
	assert.NotNil(t, resp.NetworkTrafficLogsGroups)
}

func TestICMPStored(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	assert.False(t, Settings{}.ICMPStored(now))
	assert.True(t, Settings{ICMPUntil: ICMPForever}.ICMPStored(now))
	assert.True(t, Settings{ICMPUntil: "2026-01-01T13:00:00Z"}.ICMPStored(now))
	assert.False(t, Settings{ICMPUntil: "2026-01-01T11:00:00Z"}.ICMPStored(now))
}
