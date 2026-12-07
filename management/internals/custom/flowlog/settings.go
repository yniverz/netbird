// Package flowlog adds network traffic events ("flow logging") to self-hosted management.
// [custom] fork-owned package, see custom/README.md "Flow logging".
//
// Upstream clients report connection flows (client/internal/netflow) once management
// sends them a FlowConfig. This package
//   - persists the account's flow settings (table custom_flow_settings in the main store),
//   - builds every peer's FlowConfig with a per-peer token (key in custom_flow_keys),
//   - receives the events (flow.FlowService on management's gRPC server) into flows.db,
//   - serves them: GET /api/events/network-traffic (+ /stream) and GET /api/topology.
//
// Deployment settings come from the environment: NB_FLOW_URL (where clients send their
// events, usually the management URL; unset = feature off) and NB_FLOW_* defaults for
// accounts that never saved flow settings.
package flowlog

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

// Limits of the settings (also in the OpenAPI spec).
const (
	MinIntervalSeconds = 10
	MaxIntervalSeconds = 600
	MaxRetentionDays   = 3650
	MaxRollupDays      = 3650
	ICMPForever        = "forever"
)

// Settings are the resolved flow settings of one account.
type Settings struct {
	Enabled         bool
	Groups          []string
	Counters        bool
	IntervalSeconds int
	ICMPUntil       string // RFC 3339, "forever" or ""
	DNS             bool
	ExitNodes       bool
	RetentionDays   int
	RollupDays      int
}

// Equal reports whether two settings are the same (group order ignored).
func (s Settings) Equal(o Settings) bool {
	a, b := slices.Clone(s.Groups), slices.Clone(o.Groups)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b) && s.Enabled == o.Enabled && s.Counters == o.Counters &&
		s.IntervalSeconds == o.IntervalSeconds && s.ICMPUntil == o.ICMPUntil && s.DNS == o.DNS &&
		s.ExitNodes == o.ExitNodes && s.RetentionDays == o.RetentionDays && s.RollupDays == o.RollupDays
}

// clientFieldsEqual reports whether the fields that end up in the peers' FlowConfig are equal.
func (s Settings) clientFieldsEqual(o Settings) bool {
	s.ICMPUntil, o.ICMPUntil = "", ""
	s.RetentionDays, o.RetentionDays = 0, 0
	s.RollupDays, o.RollupDays = 0, 0
	return s.Equal(o)
}

// ICMPStored reports whether ICMP flows are stored at time now.
func (s Settings) ICMPStored(now time.Time) bool {
	switch s.ICMPUntil {
	case "":
		return false
	case ICMPForever:
		return true
	}
	t, err := time.Parse(time.RFC3339, s.ICMPUntil)
	return err == nil && now.Before(t)
}

// PeerSelected reports whether a peer in peerGroups reports flows.
func (s Settings) PeerSelected(peerGroups []string) bool {
	if !s.Enabled {
		return false
	}
	if len(s.Groups) == 0 {
		return true
	}
	for _, g := range peerGroups {
		if slices.Contains(s.Groups, g) {
			return true
		}
	}
	return false
}

// Validate checks the limits.
func (s Settings) Validate() error {
	if s.IntervalSeconds < MinIntervalSeconds || s.IntervalSeconds > MaxIntervalSeconds {
		return status.Errorf(status.InvalidArgument, "network_traffic_interval_seconds must be between %d and %d", MinIntervalSeconds, MaxIntervalSeconds)
	}
	if s.RetentionDays < 1 || s.RetentionDays > MaxRetentionDays {
		return status.Errorf(status.InvalidArgument, "network_traffic_retention_days must be between 1 and %d", MaxRetentionDays)
	}
	if s.RollupDays < 0 || s.RollupDays > MaxRollupDays {
		return status.Errorf(status.InvalidArgument, "network_traffic_rollup_days must be between 0 and %d", MaxRollupDays)
	}
	if s.ICMPUntil != "" && s.ICMPUntil != ICMPForever {
		if _, err := time.Parse(time.RFC3339, s.ICMPUntil); err != nil {
			return status.Errorf(status.InvalidArgument, `network_traffic_icmp_until must be an RFC 3339 time, "forever" or empty`)
		}
	}
	return nil
}

// ApplyTo writes the settings into an ExtraSettings (existing upstream fields + FlowLog).
func (s Settings) ApplyTo(e *types.ExtraSettings) {
	if e == nil {
		return
	}
	e.FlowEnabled = s.Enabled
	e.FlowGroups = slices.Clone(s.Groups)
	if e.FlowGroups == nil {
		e.FlowGroups = []string{}
	}
	e.FlowPacketCounterEnabled = s.Counters
	e.FlowDnsCollectionEnabled = s.DNS
	e.FlowENCollectionEnabled = s.ExitNodes
	interval, icmp, dns, exit, retention, rollup := s.IntervalSeconds, s.ICMPUntil, s.DNS, s.ExitNodes, s.RetentionDays, s.RollupDays
	e.FlowLog = types.FlowLogSettings{
		IntervalSeconds: &interval, ICMPUntil: &icmp, DNSEnabled: &dns, ExitNodeEnabled: &exit,
		RetentionDays: &retention, RollupDays: &rollup,
	}
}

// merged returns s updated by a request: the three upstream fields always, FlowLog fields when set.
func (s Settings) merged(e *types.ExtraSettings) Settings {
	n := s
	n.Groups = slices.Clone(s.Groups)
	if e == nil {
		return n
	}
	n.Enabled = e.FlowEnabled
	n.Groups = slices.Clone(e.FlowGroups)
	n.Counters = e.FlowPacketCounterEnabled
	f := e.FlowLog
	if f.IntervalSeconds != nil {
		n.IntervalSeconds = *f.IntervalSeconds
	}
	if f.ICMPUntil != nil {
		n.ICMPUntil = strings.TrimSpace(*f.ICMPUntil)
	}
	if f.DNSEnabled != nil {
		n.DNS = *f.DNSEnabled
	}
	if f.ExitNodeEnabled != nil {
		n.ExitNodes = *f.ExitNodeEnabled
	}
	if f.RetentionDays != nil {
		n.RetentionDays = *f.RetentionDays
	}
	if f.RollupDays != nil {
		n.RollupDays = *f.RollupDays
	}
	return n
}

// Env holds the deployment settings from the environment.
type Env struct {
	// URL is where clients send flow events. Empty = feature off.
	URL string
	// Defaults apply to accounts that never saved flow settings.
	Defaults Settings
}

// ParseEnv reads NB_FLOW_URL and the NB_FLOW_* defaults. An invalid value is an error.
//
//	NB_FLOW_URL         receiver URL for the clients, http(s)://host[:port]; unset = off
//	NB_FLOW_ENABLED     default true (when NB_FLOW_URL is set)
//	NB_FLOW_GROUPS      comma-separated group IDs, default all peers
//	NB_FLOW_INTERVAL    Go duration, default 1m (10s..10m)
//	NB_FLOW_COUNTERS    default true
//	NB_FLOW_DNS         default false
//	NB_FLOW_EXIT_NODES  default false
//	NB_FLOW_ICMP_UNTIL  default "" (RFC 3339 or "forever")
//	NB_FLOW_RETENTION_DAYS default 7, NB_FLOW_ROLLUP_DAYS default 365
func ParseEnv(getenv func(string) string) (Env, error) {
	env := Env{Defaults: Settings{
		Enabled: false, Groups: []string{}, Counters: true, IntervalSeconds: 60,
		RetentionDays: 7, RollupDays: 365,
	}}
	raw := strings.TrimSpace(getenv("NB_FLOW_URL"))
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return env, fmt.Errorf("NB_FLOW_URL must be http(s)://host[:port], got %q", raw)
		}
		env.URL = raw
		env.Defaults.Enabled = true
	}
	d := &env.Defaults
	boolVar := func(name string, target *bool) error {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("%s: %q is not true/false", name, v)
		}
		*target = b
		return nil
	}
	intVar := func(name string, target *int) error {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("%s: %q is not a number", name, v)
		}
		*target = n
		return nil
	}
	for name, target := range map[string]*bool{
		"NB_FLOW_COUNTERS": &d.Counters, "NB_FLOW_DNS": &d.DNS, "NB_FLOW_EXIT_NODES": &d.ExitNodes,
	} {
		if err := boolVar(name, target); err != nil {
			return env, err
		}
	}
	if env.URL != "" {
		if err := boolVar("NB_FLOW_ENABLED", &d.Enabled); err != nil {
			return env, err
		}
	}
	for name, target := range map[string]*int{"NB_FLOW_RETENTION_DAYS": &d.RetentionDays, "NB_FLOW_ROLLUP_DAYS": &d.RollupDays} {
		if err := intVar(name, target); err != nil {
			return env, err
		}
	}
	if v := strings.TrimSpace(getenv("NB_FLOW_INTERVAL")); v != "" {
		dur, err := time.ParseDuration(v)
		if err != nil {
			return env, fmt.Errorf("NB_FLOW_INTERVAL: %q is not a duration", v)
		}
		d.IntervalSeconds = int(dur / time.Second)
	}
	for _, g := range strings.Split(getenv("NB_FLOW_GROUPS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			d.Groups = append(d.Groups, g)
		}
	}
	d.ICMPUntil = strings.TrimSpace(getenv("NB_FLOW_ICMP_UNTIL"))
	if err := d.Validate(); err != nil {
		return env, fmt.Errorf("NB_FLOW_* defaults: %w", err)
	}
	return env, nil
}

// settingsRecord is the persisted form (table custom_flow_settings).
type settingsRecord struct {
	AccountID       string `gorm:"primaryKey"`
	Enabled         bool
	Groups          []string `gorm:"serializer:json"`
	Counters        bool
	IntervalSeconds int
	ICMPUntil       string
	DNS             bool
	ExitNodes       bool
	RetentionDays   int
	RollupDays      int
	UpdatedAt       time.Time
}

func (settingsRecord) TableName() string { return "custom_flow_settings" }

func (r settingsRecord) settings() Settings {
	g := r.Groups
	if g == nil {
		g = []string{}
	}
	return Settings{
		Enabled: r.Enabled, Groups: g, Counters: r.Counters, IntervalSeconds: r.IntervalSeconds,
		ICMPUntil: r.ICMPUntil, DNS: r.DNS, ExitNodes: r.ExitNodes, RetentionDays: r.RetentionDays, RollupDays: r.RollupDays,
	}
}

// keyRecord holds the server-internal token key (table custom_flow_keys, one row).
type keyRecord struct {
	ID        int `gorm:"primaryKey"`
	Key       []byte
	CreatedAt time.Time
}

func (keyRecord) TableName() string { return "custom_flow_keys" }

// SettingsManager persists flow settings and wraps the integrations' extra settings
// manager, so every reader of ExtraSettings (network map, gRPC, HTTP) sees them.
type SettingsManager struct {
	inner  extra_settings.Manager
	db     *gorm.DB
	env    Env
	signer *signer

	mu    sync.Mutex
	cache map[string]cachedSettings
}

type cachedSettings struct {
	s  Settings
	at time.Time
}

const settingsCacheTTL = 5 * time.Second

var (
	activeMu sync.RWMutex
	active   *SettingsManager
)

// Active returns the settings manager the server runs with, or nil.
func Active() *SettingsManager {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return active
}

func setActive(m *SettingsManager) {
	activeMu.Lock()
	active = m
	activeMu.Unlock()
}

type gormStore interface {
	GetDB() *gorm.DB
}

// WrapExtraSettings is the hook used where the server builds its settings manager. It
// returns inner unchanged when the store has no SQL database or the environment is
// invalid (logged); the server never stops because of flow logging.
func WrapExtraSettings(inner extra_settings.Manager, store any) extra_settings.Manager {
	env, err := ParseEnv(os.Getenv)
	if err != nil {
		log.Errorf("flow logging disabled: %v", err)
		return inner
	}
	gs, ok := store.(gormStore)
	if !ok || gs.GetDB() == nil {
		log.Errorf("flow logging disabled: store has no SQL database")
		return inner
	}
	m, err := NewSettingsManager(inner, gs.GetDB(), env)
	if err != nil {
		log.Errorf("flow logging disabled: %v", err)
		return inner
	}
	setActive(m)
	if env.URL != "" {
		d := env.Defaults
		log.Infof("flow logging: clients report to %s; defaults enabled=%t groups=%d interval=%ds counters=%t", env.URL, d.Enabled, len(d.Groups), d.IntervalSeconds, d.Counters)
	} else {
		log.Infof("flow logging: NB_FLOW_URL not set, clients get no flow configuration")
	}
	return m
}

// NewSettingsManager migrates the fork tables and loads (or creates) the token key.
func NewSettingsManager(inner extra_settings.Manager, db *gorm.DB, env Env) (*SettingsManager, error) {
	if err := db.AutoMigrate(&settingsRecord{}, &keyRecord{}); err != nil {
		return nil, fmt.Errorf("migrate flow settings tables: %w", err)
	}
	key, err := loadOrCreateKey(db)
	if err != nil {
		return nil, err
	}
	return &SettingsManager{inner: inner, db: db, env: env, signer: newSigner(key), cache: map[string]cachedSettings{}}, nil
}

func loadOrCreateKey(db *gorm.DB) ([]byte, error) {
	var rec keyRecord
	err := db.Where("id = ?", 1).Limit(1).Find(&rec).Error
	if err != nil {
		return nil, fmt.Errorf("load flow token key: %w", err)
	}
	if len(rec.Key) >= 32 {
		return rec.Key, nil
	}
	key, err := randomKey()
	if err != nil {
		return nil, err
	}
	rec = keyRecord{ID: 1, Key: key, CreatedAt: time.Now().UTC()}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&rec).Error; err != nil {
		return nil, fmt.Errorf("store flow token key: %w", err)
	}
	// Another instance may have won the race: read back what is stored.
	if err := db.Where("id = ?", 1).Limit(1).Find(&rec).Error; err != nil {
		return nil, fmt.Errorf("load flow token key: %w", err)
	}
	return rec.Key, nil
}

// URL is the receiver URL clients get, "" when the feature is off.
func (m *SettingsManager) URL() string { return m.env.URL }

// Load returns the account's flow settings: the saved ones or the environment defaults.
func (m *SettingsManager) Load(ctx context.Context, accountID string) (Settings, error) {
	m.mu.Lock()
	if c, ok := m.cache[accountID]; ok && time.Since(c.at) < settingsCacheTTL {
		m.mu.Unlock()
		return c.s, nil
	}
	m.mu.Unlock()

	var recs []settingsRecord
	if err := m.db.WithContext(ctx).Where("account_id = ?", accountID).Limit(1).Find(&recs).Error; err != nil {
		return Settings{}, fmt.Errorf("load flow settings: %w", err)
	}
	s := m.env.Defaults
	s.Groups = slices.Clone(s.Groups)
	if len(recs) == 1 {
		s = recs[0].settings()
	}
	m.mu.Lock()
	m.cache[accountID] = cachedSettings{s: s, at: time.Now()}
	m.mu.Unlock()
	return s, nil
}

// Save stores the account's flow settings.
func (m *SettingsManager) Save(ctx context.Context, accountID string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	rec := settingsRecord{
		AccountID: accountID, Enabled: s.Enabled, Groups: slices.Clone(s.Groups), Counters: s.Counters,
		IntervalSeconds: s.IntervalSeconds, ICMPUntil: s.ICMPUntil, DNS: s.DNS, ExitNodes: s.ExitNodes,
		RetentionDays: s.RetentionDays, RollupDays: s.RollupDays, UpdatedAt: time.Now().UTC(),
	}
	if rec.Groups == nil {
		rec.Groups = []string{}
	}
	if err := m.db.WithContext(ctx).Save(&rec).Error; err != nil {
		return fmt.Errorf("save flow settings: %w", err)
	}
	m.mu.Lock()
	delete(m.cache, accountID)
	m.mu.Unlock()
	return nil
}

// GetExtraSettings implements extra_settings.Manager.
func (m *SettingsManager) GetExtraSettings(ctx context.Context, accountID string) (*types.ExtraSettings, error) {
	e, err := m.inner.GetExtraSettings(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		e = &types.ExtraSettings{}
	}
	s, err := m.Load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	s.ApplyTo(e)
	return e, nil
}

// UpdateExtraSettings implements extra_settings.Manager. The request's FlowLog fields that are
// nil keep their value. It reports a change when the peers' FlowConfig changes, so management
// pushes the new configuration to every peer. e is updated with the resolved settings.
func (m *SettingsManager) UpdateExtraSettings(ctx context.Context, accountID, userID string, e *types.ExtraSettings) (bool, error) {
	innerChanged, err := m.inner.UpdateExtraSettings(ctx, accountID, userID, e)
	if err != nil {
		return false, err
	}
	if e == nil {
		return innerChanged, nil
	}
	old, err := m.Load(ctx, accountID)
	if err != nil {
		return false, err
	}
	n := old.merged(e)
	if err := n.Validate(); err != nil {
		return false, err
	}
	// Saved only when something changed: until then the environment defaults keep applying.
	if !n.Equal(old) {
		if err := m.Save(ctx, accountID, n); err != nil {
			return false, err
		}
	}
	n.ApplyTo(e)
	clientChanged := !n.clientFieldsEqual(old)
	if clientChanged {
		signalConfigChanged(accountID)
	}
	return innerChanged || clientChanged, nil
}
