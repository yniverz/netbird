package grpc

// [custom] flow logging for self-hosted management.
//
// Upstream NetBird clients can report connection flows ("network traffic events")
// to a flow receiver, but self-hosted management never tells them where to send
// them: the open-source integrations hook ExtendNetBirdConfig returns the config
// unchanged. This file adds a FlowConfig to every peer's NetbirdConfig from
// environment variables, so any receiver that implements flow/proto/flow.proto
// can collect the events.
//
//	NB_FLOW_URL          receiver URL, http:// (plain gRPC) or https://. Unset = feature off,
//	                     nothing is sent (upstream behaviour).
//	NB_FLOW_ENABLED      true (default) or false. false still sends an explicit
//	                     "disabled" config, which stops clients that were enabled earlier.
//	NB_FLOW_GROUPS       comma-separated group IDs. Peers in none of them get "disabled".
//	                     Empty = all peers.
//	NB_FLOW_INTERVAL     reporting/aggregation window, Go duration (default 1m, min 10s).
//	NB_FLOW_COUNTERS     byte/packet counters, true (default) or false.
//	NB_FLOW_DNS          collect DNS flows (UDP 53 and the DNS forwarder), default false.
//	NB_FLOW_EXIT_NODES   collect flows through exit nodes, default false.
//	NB_FLOW_SECRET       shared secret. Each peer gets payload = peer ID and
//	                     signature = base64url(HMAC-SHA256(secret, payload)); the client
//	                     sends "Bearer <signature>.<payload>" and the receiver can verify it.
//
// An invalid value disables the feature (logged), it never stops the server.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/shared/management/proto"
)

type flowSettings struct {
	url       string
	enabled   bool
	groups    map[string]struct{}
	interval  time.Duration
	counters  bool
	dns       bool
	exitNodes bool
	secret    []byte
}

var (
	flowSettingsOnce   sync.Once
	flowSettingsLoaded *flowSettings
)

// customFlowConfig adds the flow configuration for peerID to cfg. It is called
// after the integrations hook wherever management builds a NetbirdConfig.
func customFlowConfig(peerID string, peerGroups []string, cfg *proto.NetbirdConfig) *proto.NetbirdConfig {
	flowSettingsOnce.Do(func() {
		s, err := parseFlowSettings(os.Getenv)
		if err != nil {
			log.Errorf("flow logging disabled: %v", err)
			return
		}
		if s != nil {
			log.Infof("flow logging configured: url=%s enabled=%t groups=%d interval=%s counters=%t dns=%t exit_nodes=%t",
				s.url, s.enabled, len(s.groups), s.interval, s.counters, s.dns, s.exitNodes)
		}
		flowSettingsLoaded = s
	})
	return applyFlowSettings(flowSettingsLoaded, peerID, peerGroups, cfg)
}

func applyFlowSettings(s *flowSettings, peerID string, peerGroups []string, cfg *proto.NetbirdConfig) *proto.NetbirdConfig {
	if s == nil || cfg == nil {
		return cfg
	}
	flow := &proto.FlowConfig{
		Url:      s.url,
		Interval: durationpb.New(s.interval),
		Enabled:  s.enabled && s.peerSelected(peerGroups),
	}
	if flow.Enabled {
		flow.Counters = s.counters
		flow.DnsCollection = s.dns
		flow.ExitNodeCollection = s.exitNodes
		flow.TokenPayload = peerID
		flow.TokenSignature = flowSignature(s.secret, peerID)
	}
	cfg.Flow = flow
	return cfg
}

func (s *flowSettings) peerSelected(peerGroups []string) bool {
	if len(s.groups) == 0 {
		return true
	}
	for _, g := range peerGroups {
		if _, ok := s.groups[g]; ok {
			return true
		}
	}
	return false
}

func flowSignature(secret []byte, payload string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func parseFlowSettings(getenv func(string) string) (*flowSettings, error) {
	raw := strings.TrimSpace(getenv("NB_FLOW_URL"))
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("NB_FLOW_URL must be http(s)://host:port, got %q", raw)
	}
	s := &flowSettings{url: raw, groups: map[string]struct{}{}, interval: time.Minute}

	boolVar := func(name string, def bool) (bool, error) {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return def, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("%s: %q is not true/false", name, v)
		}
		return b, nil
	}
	if s.enabled, err = boolVar("NB_FLOW_ENABLED", true); err != nil {
		return nil, err
	}
	if s.counters, err = boolVar("NB_FLOW_COUNTERS", true); err != nil {
		return nil, err
	}
	if s.dns, err = boolVar("NB_FLOW_DNS", false); err != nil {
		return nil, err
	}
	if s.exitNodes, err = boolVar("NB_FLOW_EXIT_NODES", false); err != nil {
		return nil, err
	}
	if v := strings.TrimSpace(getenv("NB_FLOW_INTERVAL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 10*time.Second {
			return nil, fmt.Errorf("NB_FLOW_INTERVAL: %q must be a duration of at least 10s", v)
		}
		s.interval = d
	}
	for _, g := range strings.Split(getenv("NB_FLOW_GROUPS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			s.groups[g] = struct{}{}
		}
	}
	secret := getenv("NB_FLOW_SECRET")
	if s.enabled && len(secret) < 16 {
		return nil, fmt.Errorf("NB_FLOW_SECRET must be set (at least 16 characters) when flow logging is enabled")
	}
	s.secret = []byte(secret)
	return s, nil
}
