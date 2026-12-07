package flowlog

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// Per-peer flow tokens. The client sends "Bearer <signature>.<payload>" (flow/client/auth.go).
// payload = "<peer id>.<interval seconds>": the interval is part of it so that changing the
// interval changes every token, which makes clients rebuild their flow client (they only
// pick up a new interval then). signature = base64url(HMAC-SHA256(key, payload)), the key is
// server-internal (table custom_flow_keys), no shared secret file.

type signer struct{ key []byte }

func newSigner(key []byte) *signer { return &signer{key: key} }

func randomKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("generate flow token key: %w", err)
	}
	return k, nil
}

func (s *signer) mac(payload string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// token returns payload and signature for a peer.
func (s *signer) token(peerID string, intervalSeconds int) (payload, signature string) {
	payload = peerID + "." + strconv.Itoa(intervalSeconds)
	return payload, s.mac(payload)
}

// verify checks an authorization header value and returns the peer ID.
func (s *signer) verify(header string) (string, error) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return "", fmt.Errorf("not a bearer token")
	}
	sig, payload, ok := strings.Cut(tok, ".")
	if !ok || payload == "" {
		return "", fmt.Errorf("malformed token")
	}
	if !hmac.Equal([]byte(sig), []byte(s.mac(payload))) {
		return "", fmt.Errorf("bad signature")
	}
	i := strings.LastIndexByte(payload, '.')
	if i <= 0 {
		return "", fmt.Errorf("malformed payload")
	}
	if _, err := strconv.Atoi(payload[i+1:]); err != nil {
		return "", fmt.Errorf("malformed payload")
	}
	return payload[:i], nil
}

// ApplyFlowConfig is the hook called wherever management builds a peer's NetbirdConfig,
// right after the integrations hook. It sets cfg.Flow from the account's flow settings,
// which the active settings manager put into extra. Without NB_FLOW_URL it changes nothing
// (upstream behaviour). Peers outside the groups, or a disabled account, get an explicit
// disabled config, which stops clients that were enabled before.
func ApplyFlowConfig(peerID string, peerGroups []string, cfg *proto.NetbirdConfig, extra *types.ExtraSettings) *proto.NetbirdConfig {
	m := Active()
	if m == nil || m.env.URL == "" || cfg == nil {
		return cfg
	}
	s := settingsFromExtra(extra, m.env.Defaults)
	cfg.Flow = m.flowConfig(peerID, peerGroups, s)
	return cfg
}

func (m *SettingsManager) flowConfig(peerID string, peerGroups []string, s Settings) *proto.FlowConfig {
	interval := time.Duration(s.IntervalSeconds) * time.Second
	flow := &proto.FlowConfig{
		Url:      m.env.URL,
		Interval: durationpb.New(interval),
		Enabled:  s.PeerSelected(peerGroups),
	}
	if flow.Enabled {
		flow.Counters = s.Counters
		flow.DnsCollection = s.DNS
		flow.ExitNodeCollection = s.ExitNodes
		flow.TokenPayload, flow.TokenSignature = m.signer.token(peerID, s.IntervalSeconds)
	}
	return flow
}

// settingsFromExtra reads resolved settings back from an ExtraSettings filled by ApplyTo.
// Fields that are missing (extra built elsewhere) fall back to the defaults.
func settingsFromExtra(e *types.ExtraSettings, def Settings) Settings {
	if e == nil {
		return def
	}
	s := def
	s.Enabled = e.FlowEnabled
	s.Groups = e.FlowGroups
	s.Counters = e.FlowPacketCounterEnabled
	s.DNS = e.FlowDnsCollectionEnabled
	s.ExitNodes = e.FlowENCollectionEnabled
	f := e.FlowLog
	if f.IntervalSeconds != nil && *f.IntervalSeconds >= MinIntervalSeconds {
		s.IntervalSeconds = *f.IntervalSeconds
	}
	if f.ICMPUntil != nil {
		s.ICMPUntil = *f.ICMPUntil
	}
	if f.RetentionDays != nil {
		s.RetentionDays = *f.RetentionDays
	}
	if f.RollupDays != nil {
		s.RollupDays = *f.RollupDays
	}
	return s
}
