package flowlog

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/management/server/geolocation"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Endpoint types, as the dashboard's TrafficEventMachineType knows them.
const (
	TypeUnknown        = "UNKNOWN"
	TypePeer           = "PEER"
	TypeHostResource   = "HOST_RESOURCE"
	TypeSubnetResource = "SUBNET_RESOURCE"
	TypeDomainResource = "DOMAIN_RESOURCE"
	TypeRoute          = "ROUTE"
)

var (
	eventTypeNames = map[int]string{0: "TYPE_UNKNOWN", 1: "TYPE_START", 2: "TYPE_END", 3: "TYPE_DROP"}
	directionNames = map[int]string{0: "DIRECTION_UNKNOWN", 1: "INGRESS", 2: "EGRESS"}
)

// userInfo is the part of a user the events show.
type userInfo struct{ ID, Email, Name string }

// UsersFunc resolves an account's users (ID -> email/name). The server wires the account
// manager's lookup, which also knows users that live only in the IdP.
type UsersFunc func(ctx context.Context, accountID, userID string) (map[string]userInfo, error)

// snapshot is everything needed to turn stored rows into API events for one account.
type snapshot struct {
	at        time.Time
	accountID string
	dnsDomain string

	peers      map[string]*nbpeer.Peer // by ID, incl. hidden proxy peers
	peerByIP   map[netip.Addr]*nbpeer.Peer
	resByPub   map[string]*resourceTypes.NetworkResource
	resByID    map[string]*resourceTypes.NetworkResource
	hostRes    map[netip.Addr]*resourceTypes.NetworkResource
	subnetRes  []*resourceTypes.NetworkResource // narrowest first
	routes     []*route.Route                   // legacy routes with a network prefix, narrowest first
	policies   map[string]*types.Policy         // by ID and public ID
	users      map[string]userInfo
	userLookup map[string]userInfo // by lower-case email/name, for search
}

type enricher struct {
	store            store.Store
	geo              geolocation.Geolocation
	users            UsersFunc
	defaultDNSDomain string

	mu    sync.Mutex
	cache map[string]*snapshot

	geoMu    sync.Mutex
	geoCache map[netip.Addr]api.NetworkTrafficLocation
}

const snapshotTTL = 30 * time.Second

func newEnricher(st store.Store, geo geolocation.Geolocation, users UsersFunc, dnsDomain string) *enricher {
	return &enricher{store: st, geo: geo, users: users, defaultDNSDomain: dnsDomain,
		cache: map[string]*snapshot{}, geoCache: map[netip.Addr]api.NetworkTrafficLocation{}}
}

// get returns a fresh enough snapshot of the account. userID is the API caller (for the
// user lookup's permission check).
func (e *enricher) get(ctx context.Context, accountID, userID string) (*snapshot, error) {
	e.mu.Lock()
	if s, ok := e.cache[accountID]; ok && time.Since(s.at) < snapshotTTL {
		e.mu.Unlock()
		return s, nil
	}
	e.mu.Unlock()
	s, err := e.build(ctx, accountID, userID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.cache[accountID] = s
	e.mu.Unlock()
	return s, nil
}

func (e *enricher) build(ctx context.Context, accountID, userID string) (*snapshot, error) {
	none := store.LockingStrengthNone
	peers, err := e.store.GetAccountPeers(ctx, none, accountID, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("peers: %w", err)
	}
	resources, err := e.store.GetNetworkResourcesByAccountID(ctx, none, accountID)
	if err != nil {
		return nil, fmt.Errorf("network resources: %w", err)
	}
	routes, err := e.store.GetAccountRoutes(ctx, none, accountID)
	if err != nil {
		return nil, fmt.Errorf("routes: %w", err)
	}
	policies, err := e.store.GetAccountPolicies(ctx, none, accountID)
	if err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	s := &snapshot{
		at: time.Now(), accountID: accountID, dnsDomain: e.defaultDNSDomain,
		peers: map[string]*nbpeer.Peer{}, peerByIP: map[netip.Addr]*nbpeer.Peer{},
		resByPub: map[string]*resourceTypes.NetworkResource{}, resByID: map[string]*resourceTypes.NetworkResource{},
		hostRes: map[netip.Addr]*resourceTypes.NetworkResource{}, policies: map[string]*types.Policy{},
		users: map[string]userInfo{}, userLookup: map[string]userInfo{},
	}
	if settings, err := e.store.GetAccountSettings(ctx, none, accountID); err == nil && settings.DNSDomain != "" {
		s.dnsDomain = settings.DNSDomain
	}
	for _, p := range peers {
		s.peers[p.ID] = p
		if p.IP.IsValid() {
			s.peerByIP[p.IP.Unmap()] = p
		}
		if p.IPv6.IsValid() {
			s.peerByIP[p.IPv6] = p
		}
	}
	for _, r := range resources {
		s.resByID[r.ID] = r
		if r.PublicID != "" {
			s.resByPub[r.PublicID] = r
		}
		if !r.Prefix.IsValid() {
			continue
		}
		if r.Type == resourceTypes.Host || r.Prefix.IsSingleIP() {
			s.hostRes[r.Prefix.Addr().Unmap()] = r
		} else {
			s.subnetRes = append(s.subnetRes, r)
		}
	}
	sort.SliceStable(s.subnetRes, func(i, j int) bool { return s.subnetRes[i].Prefix.Bits() > s.subnetRes[j].Prefix.Bits() })
	for _, r := range routes {
		if r.Network.IsValid() && r.Enabled {
			s.routes = append(s.routes, r)
		}
	}
	sort.SliceStable(s.routes, func(i, j int) bool { return s.routes[i].Network.Bits() > s.routes[j].Network.Bits() })
	for _, p := range policies {
		s.policies[p.ID] = p
		if p.PublicID != "" {
			s.policies[p.PublicID] = p
		}
	}
	if e.users != nil {
		if us, err := e.users(ctx, accountID, userID); err == nil {
			s.users = us
		}
	}
	if len(s.users) == 0 {
		if us, err := e.store.GetAccountUsers(ctx, none, accountID); err == nil {
			for _, u := range us {
				s.users[u.Id] = userInfo{ID: u.Id, Email: u.Email, Name: u.Name}
			}
		}
	}
	for _, u := range s.users {
		if u.Email != "" {
			s.userLookup[strings.ToLower(u.Email)] = u
		}
	}
	return s, nil
}

// peerName is the display name; hidden reverse-proxy peers are named after their cluster.
func peerName(p *nbpeer.Peer) string {
	if p.ProxyMeta.Embedded {
		return "proxy " + p.ProxyMeta.Cluster
	}
	return p.Name
}

func peerOS(p *nbpeer.Peer) string {
	v := p.Meta.OSVersion
	if v == "" {
		v = p.Meta.Core
	}
	return strings.TrimSpace(p.Meta.OS + " " + v)
}

func (s *snapshot) peerFQDN(p *nbpeer.Peer) string {
	if p.DNSLabel == "" || p.ProxyMeta.Embedded {
		return ""
	}
	if s.dnsDomain == "" {
		return p.DNSLabel
	}
	return p.DNSLabel + "." + s.dnsDomain
}

// endpoint describes one side of a row. reporter is the reporting peer (for routes).
type endpoint struct {
	typ, id, name string
	peer          *nbpeer.Peer
	resource      *resourceTypes.NetworkResource
	dns           string
}

func (s *snapshot) resolve(ip netip.Addr, publicID string, reporter *nbpeer.Peer) endpoint {
	if r, ok := s.resByPub[publicID]; ok && publicID != "" {
		return resourceEndpoint(r)
	}
	if p, ok := s.peerByIP[ip]; ok {
		return endpoint{typ: TypePeer, id: p.ID, name: peerName(p), peer: p, dns: s.peerFQDN(p)}
	}
	if r, ok := s.hostRes[ip]; ok {
		return resourceEndpoint(r)
	}
	for _, r := range s.subnetRes {
		if r.Prefix.Contains(ip) {
			return resourceEndpoint(r)
		}
	}
	var match *route.Route
	for _, rt := range s.routes {
		if publicID != "" && string(rt.ID) == publicID {
			match = rt
			break
		}
		if !rt.Network.Contains(ip) {
			continue
		}
		if match == nil || (reporter != nil && (rt.Peer == reporter.ID || rt.Peer == reporter.Key) && rt.Network.Bits() >= match.Network.Bits()) {
			match = rt
		}
	}
	if match != nil {
		return endpoint{typ: TypeRoute, id: string(match.ID), name: string(match.NetID)}
	}
	return endpoint{typ: TypeUnknown}
}

func resourceEndpoint(r *resourceTypes.NetworkResource) endpoint {
	ep := endpoint{id: r.ID, name: r.Name, resource: r}
	switch r.Type {
	case resourceTypes.Host:
		ep.typ = TypeHostResource
	case resourceTypes.Subnet:
		ep.typ = TypeSubnetResource
	case resourceTypes.Domain:
		ep.typ = TypeDomainResource
		ep.dns = r.Domain
	default:
		ep.typ = TypeUnknown
	}
	return ep
}

func (e *enricher) geoOf(ep endpoint, ip netip.Addr) api.NetworkTrafficLocation {
	if ep.peer != nil {
		return api.NetworkTrafficLocation{CountryCode: ep.peer.Location.CountryCode, CityName: ep.peer.Location.CityName}
	}
	if e.geo == nil || !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || isCGNAT(ip) {
		return api.NetworkTrafficLocation{}
	}
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	if loc, ok := e.geoCache[ip]; ok {
		return loc
	}
	loc := api.NetworkTrafficLocation{}
	if rec, err := e.geo.Lookup(net.IP(ip.AsSlice())); err == nil && rec != nil {
		loc = api.NetworkTrafficLocation{CountryCode: rec.Country.ISOCode, CityName: rec.City.Names.En}
	}
	if len(e.geoCache) > 10000 {
		e.geoCache = map[netip.Addr]api.NetworkTrafficLocation{}
	}
	e.geoCache[ip] = loc
	return loc
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isCGNAT(ip netip.Addr) bool { return ip.Is4() && cgnat.Contains(ip) }

func address(ip string, port *int) string {
	if port == nil || *port == 0 {
		return ip
	}
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + strconv.Itoa(*port)
	}
	return ip + ":" + strconv.Itoa(*port)
}

func (e *enricher) apiEndpoint(ep endpoint, ip string, port *int) api.NetworkTrafficEndpoint {
	addr, _ := netip.ParseAddr(ip)
	out := api.NetworkTrafficEndpoint{
		Id: ep.id, Type: ep.typ, Name: ep.name, Address: address(ip, port), GeoLocation: e.geoOf(ep, addr),
	}
	if ep.peer != nil {
		os := peerOS(ep.peer)
		out.Os = &os
	}
	if ep.dns != "" {
		d := ep.dns
		out.DnsLabel = &d
	}
	return out
}

// uuidString formats 16 bytes as a UUID, anything else as hex.
func uuidString(b []byte) string {
	if len(b) != 16 {
		return fmt.Sprintf("%x", b)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// event converts a stored row into the API's NetworkTrafficEvent.
func (e *enricher) event(s *snapshot, r Row) api.NetworkTrafficEvent {
	reporter := s.peers[r.PeerID]
	srcIP, _ := netip.ParseAddr(r.SrcIP)
	dstIP, _ := netip.ParseAddr(r.DstIP)
	src := s.resolve(srcIP, r.SrcResource, reporter)
	dst := s.resolve(dstIP, r.DstResource, reporter)

	ev := api.NetworkTrafficEvent{
		// One row per stored event: the dashboard keys its table rows by flow_id, so it is the
		// (unique) event ID, not the client's connection ID, which repeats across windows.
		FlowId:      uuidString(r.EventID),
		ReporterId:  r.PeerID,
		Source:      e.apiEndpoint(src, r.SrcIP, r.SrcPort),
		Destination: e.apiEndpoint(dst, r.DstIP, r.DstPort),
		Protocol:    r.Protocol,
		Direction:   directionNames[r.Direction],
		RxBytes:     int(r.RxBytes),
		RxPackets:   int(r.RxPackets),
		TxBytes:     int(r.TxBytes),
		TxPackets:   int(r.TxPackets),
		NumOfStarts: int(r.Starts),
		NumOfEnds:   int(r.Ends),
		NumOfDrops:  int(r.Drops),
		WindowStart: time.UnixMilli(r.WindowStart).UTC(),
		WindowEnd:   time.UnixMilli(r.WindowEnd).UTC(),
		Events: []api.NetworkTrafficSubEvent{{
			Type: eventTypeNames[r.Type], Timestamp: time.UnixMilli(r.TS).UTC(),
		}},
	}
	if ev.Direction == "" {
		ev.Direction = directionNames[0]
	}
	if ev.Events[0].Type == "" {
		ev.Events[0].Type = eventTypeNames[0]
	}
	if r.ICMPType != nil {
		ev.Icmp.Type = *r.ICMPType
	}
	if r.ICMPCode != nil {
		ev.Icmp.Code = *r.ICMPCode
	}
	if r.RuleID != "" {
		ev.Policy.Id = r.RuleID
		if p, ok := s.policies[r.RuleID]; ok {
			ev.Policy = api.NetworkTrafficPolicy{Id: p.ID, Name: p.Name}
		}
	}
	if u, ok := s.userOf(reporter, src, dst); ok {
		ev.User = api.NetworkTrafficUser{Id: u.ID, Email: u.Email, Name: u.Name}
	}
	return ev
}

// userOf is the user behind the event: the reporting peer's user, else (routed traffic, the
// router has no user) the user of the peer at either end.
func (s *snapshot) userOf(reporter *nbpeer.Peer, src, dst endpoint) (userInfo, bool) {
	for _, p := range []*nbpeer.Peer{reporter, src.peer, dst.peer} {
		if p == nil || p.UserID == "" {
			continue
		}
		if u, ok := s.users[p.UserID]; ok {
			return u, true
		}
		return userInfo{ID: p.UserID}, true
	}
	return userInfo{}, false
}

// UsersFromAccountManager adapts the account manager's user lookup.
func UsersFromAccountManager(get func(ctx context.Context, accountID, userID string) (map[string]*types.UserInfo, error)) UsersFunc {
	return func(ctx context.Context, accountID, userID string) (map[string]userInfo, error) {
		us, err := get(ctx, accountID, userID)
		if err != nil {
			return nil, err
		}
		out := make(map[string]userInfo, len(us))
		for id, u := range us {
			if u == nil {
				continue
			}
			out[id] = userInfo{ID: id, Email: u.Email, Name: u.Name}
		}
		return out, nil
	}
}
