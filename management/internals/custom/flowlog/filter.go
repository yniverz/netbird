package flowlog

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	defaultPageSize = 1000
	maxPageSize     = 50000
)

// query holds the parsed request parameters of the traffic events endpoints.
type query struct {
	page, pageSize int
	userID         string
	reporterID     string
	sourceID       string
	destinationID  string
	protocol       *int
	eventType      *int // 0..3
	routed         *bool
	direction      *int
	search         string
	start, end     *time.Time
}

func parseQuery(r *http.Request, paging bool) (query, error) {
	v := r.URL.Query()
	q := query{page: 1, pageSize: defaultPageSize}
	bad := func(name string) error {
		return status.Errorf(status.BadRequest, "invalid %s", name)
	}
	if paging {
		if s := v.Get("page"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 {
				return q, bad("page")
			}
			q.page = n
		}
		if s := v.Get("page_size"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > maxPageSize {
				return q, bad("page_size")
			}
			q.pageSize = n
		}
		for name, target := range map[string]**time.Time{"start_date": &q.start, "end_date": &q.end} {
			if s := v.Get(name); s != "" {
				t, err := time.Parse(time.RFC3339, s)
				if err != nil {
					return q, bad(name)
				}
				*target = &t
			}
		}
	}
	q.userID, q.reporterID = v.Get("user_id"), v.Get("reporter_id")
	q.sourceID, q.destinationID = v.Get("source_id"), v.Get("destination_id")
	q.search = strings.ToLower(strings.TrimSpace(v.Get("search")))
	if s := v.Get("protocol"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return q, bad("protocol")
		}
		q.protocol = &n
	}
	if s := v.Get("type"); s != "" {
		n, ok := indexOf(eventTypeNames, s)
		if !ok {
			return q, bad("type")
		}
		q.eventType = &n
	}
	if s := v.Get("direction"); s != "" {
		n, ok := indexOf(directionNames, s)
		if !ok {
			return q, bad("direction")
		}
		q.direction = &n
	}
	switch v.Get("connection_type") {
	case "":
	case "P2P":
		f := false
		q.routed = &f
	case "ROUTED":
		t := true
		q.routed = &t
	default:
		return q, bad("connection_type")
	}
	return q, nil
}

func indexOf(m map[int]string, s string) (int, bool) {
	for k, v := range m {
		if v == s {
			return k, true
		}
	}
	return 0, false
}

// idMatch is what an endpoint ID filter (peer or resource) resolves to.
type idMatch struct {
	none      bool // unknown ID: nothing matches
	ips       []string
	publicIDs []string
	ranges    [][2]int64 // IPv4 ranges (subnet resources)
	prefixes  []netip.Prefix
}

func (m idMatch) sql(ipCol, nCol, resCol string) (string, []any) {
	if m.none {
		return "0", nil
	}
	var parts []string
	var args []any
	if len(m.ips) > 0 {
		parts = append(parts, ipCol+" IN ("+placeholders(len(m.ips))+")")
		for _, ip := range m.ips {
			args = append(args, ip)
		}
	}
	if len(m.publicIDs) > 0 {
		parts = append(parts, resCol+" IN ("+placeholders(len(m.publicIDs))+")")
		for _, id := range m.publicIDs {
			args = append(args, id)
		}
	}
	for _, r := range m.ranges {
		parts = append(parts, "("+nCol+" BETWEEN ? AND ?)")
		args = append(args, r[0], r[1])
	}
	if len(parts) == 0 {
		return "0", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

func (m idMatch) match(ip, publicID string) bool {
	if m.none {
		return false
	}
	for _, x := range m.ips {
		if x == ip {
			return true
		}
	}
	for _, x := range m.publicIDs {
		if publicID != "" && x == publicID {
			return true
		}
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		for _, p := range m.prefixes {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func v4range(p netip.Prefix) ([2]int64, bool) {
	if !p.Addr().Unmap().Is4() {
		return [2]int64{}, false
	}
	p = p.Masked()
	b := p.Addr().Unmap().As4()
	lo := int64(binary.BigEndian.Uint32(b[:]))
	hi := lo + (int64(1) << (32 - p.Bits())) - 1
	return [2]int64{lo, hi}, true
}

// resolveID turns a peer or resource ID into addresses / public IDs.
func (s *snapshot) resolveID(id string) idMatch {
	if p, ok := s.peers[id]; ok {
		var m idMatch
		if p.IP.IsValid() {
			m.ips = append(m.ips, p.IP.Unmap().String())
		}
		if p.IPv6.IsValid() {
			m.ips = append(m.ips, p.IPv6.String())
		}
		return m
	}
	if r, ok := s.resByID[id]; ok {
		var m idMatch
		if r.PublicID != "" {
			m.publicIDs = append(m.publicIDs, r.PublicID)
		}
		if r.Prefix.IsValid() {
			if r.Prefix.IsSingleIP() {
				m.ips = append(m.ips, r.Prefix.Addr().Unmap().String())
			} else {
				m.prefixes = append(m.prefixes, r.Prefix)
				if rg, ok := v4range(r.Prefix); ok {
					m.ranges = append(m.ranges, rg)
				}
			}
		}
		return m
	}
	return idMatch{none: true}
}

// filter is a query resolved against an account snapshot. It yields the SQL condition for
// the list endpoint and the same predicate in memory for the live stream.
type filter struct {
	q        query
	account  string
	user     *idMatch // rows touching the user's peers
	userPeer map[string]bool
	reporter string
	source   *idMatch
	dest     *idMatch
	search   *searchMatch
}

type searchMatch struct {
	text      string
	ips       map[string]bool
	publicIDs map[string]bool
	peerIDs   map[string]bool
	port      *int
}

func (s *snapshot) newFilter(q query) filter {
	f := filter{q: q, account: s.accountID, reporter: q.reporterID}
	if q.userID != "" {
		m := idMatch{}
		f.userPeer = map[string]bool{}
		for _, p := range s.peers {
			if p.UserID == q.userID {
				f.userPeer[p.ID] = true
				pm := s.resolveID(p.ID)
				m.ips = append(m.ips, pm.ips...)
			}
		}
		if len(m.ips) == 0 {
			m.none = true
		}
		f.user = &m
	}
	if q.sourceID != "" {
		m := s.resolveID(q.sourceID)
		f.source = &m
	}
	if q.destinationID != "" {
		m := s.resolveID(q.destinationID)
		f.dest = &m
	}
	if q.search != "" {
		f.search = s.searchMatch(q.search)
	}
	return f
}

// searchMatch resolves a search text to the addresses and IDs whose names, emails or
// addresses contain it (case-insensitive).
func (s *snapshot) searchMatch(text string) *searchMatch {
	m := &searchMatch{text: text, ips: map[string]bool{}, publicIDs: map[string]bool{}, peerIDs: map[string]bool{}}
	if n, err := strconv.Atoi(text); err == nil && n >= 0 && n <= 65535 {
		m.port = &n
	}
	addPeer := func(id string) {
		pm := s.resolveID(id)
		for _, ip := range pm.ips {
			m.ips[ip] = true
		}
	}
	for _, p := range s.peers {
		if strings.Contains(strings.ToLower(peerName(p)), text) || strings.Contains(strings.ToLower(s.peerFQDN(p)), text) {
			addPeer(p.ID)
		}
		if u, ok := s.users[p.UserID]; ok && p.UserID != "" &&
			(strings.Contains(strings.ToLower(u.Email), text) || strings.Contains(strings.ToLower(u.Name), text)) {
			addPeer(p.ID)
			m.peerIDs[p.ID] = true
		}
	}
	for _, r := range s.resByID {
		if strings.Contains(strings.ToLower(r.Name), text) || strings.Contains(strings.ToLower(r.Domain), text) {
			if r.PublicID != "" {
				m.publicIDs[r.PublicID] = true
			}
			if r.Prefix.IsValid() && r.Prefix.IsSingleIP() {
				m.ips[r.Prefix.Addr().Unmap().String()] = true
			}
		}
	}
	return m
}

func keys(m map[string]bool) []any {
	out := make([]any, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// sql returns the WHERE condition and its arguments.
func (f filter) sql() (string, []any) {
	conds := []string{"account_id = ?"}
	args := []any{f.account}
	add := func(c string, a ...any) {
		conds = append(conds, c)
		args = append(args, a...)
	}
	if f.q.start != nil {
		add("ts >= ?", f.q.start.UnixMilli())
	}
	if f.q.end != nil {
		add("ts <= ?", f.q.end.UnixMilli())
	}
	if f.reporter != "" {
		add("peer_id = ?", f.reporter)
	}
	if f.q.protocol != nil {
		add("protocol = ?", *f.q.protocol)
	}
	if f.q.direction != nil {
		add("direction = ?", *f.q.direction)
	}
	if f.q.routed != nil {
		if *f.q.routed {
			add("routed = 1")
		} else {
			add("routed = 0")
		}
	}
	if t := f.q.eventType; t != nil {
		switch *t {
		case 1:
			add("(type = 1 OR starts > 0)")
		case 2:
			add("(type = 2 OR ends > 0)")
		case 3:
			add("(type = 3 OR drops > 0)")
		default:
			add("(type = 0 AND starts = 0 AND ends = 0 AND drops = 0)")
		}
	}
	if f.user != nil {
		peerIDs := map[string]bool{}
		for k := range f.userPeer {
			peerIDs[k] = true
		}
		c1, a1 := f.user.sql("src_ip", "src_n", "src_resource")
		c2, a2 := f.user.sql("dst_ip", "dst_n", "dst_resource")
		c := "(" + c1 + " OR " + c2
		a := append(a1, a2...)
		if len(peerIDs) > 0 {
			c += " OR peer_id IN (" + placeholders(len(peerIDs)) + ")"
			a = append(a, keys(peerIDs)...)
		}
		add(c+")", a...)
	}
	if f.source != nil {
		c, a := f.source.sql("src_ip", "src_n", "src_resource")
		add(c, a...)
	}
	if f.dest != nil {
		c, a := f.dest.sql("dst_ip", "dst_n", "dst_resource")
		add(c, a...)
	}
	if m := f.search; m != nil {
		like := "%" + escapeLike(m.text) + "%"
		parts := []string{`src_ip LIKE ? ESCAPE '\'`, `dst_ip LIKE ? ESCAPE '\'`}
		a := []any{like, like}
		if len(m.ips) > 0 {
			ph := placeholders(len(m.ips))
			parts = append(parts, "src_ip IN ("+ph+")", "dst_ip IN ("+ph+")")
			a = append(a, keys(m.ips)...)
			a = append(a, keys(m.ips)...)
		}
		if len(m.publicIDs) > 0 {
			ph := placeholders(len(m.publicIDs))
			parts = append(parts, "src_resource IN ("+ph+")", "dst_resource IN ("+ph+")")
			a = append(a, keys(m.publicIDs)...)
			a = append(a, keys(m.publicIDs)...)
		}
		if len(m.peerIDs) > 0 {
			parts = append(parts, "peer_id IN ("+placeholders(len(m.peerIDs))+")")
			a = append(a, keys(m.peerIDs)...)
		}
		if m.port != nil {
			parts = append(parts, "dst_port = ?", "src_port = ?")
			a = append(a, *m.port, *m.port)
		}
		add("("+strings.Join(parts, " OR ")+")", a...)
	}
	return strings.Join(conds, " AND "), args
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// match is the in-memory version of sql (without the date range).
func (f filter) match(r Row) bool {
	if r.AccountID != f.account {
		return false
	}
	if f.reporter != "" && r.PeerID != f.reporter {
		return false
	}
	if f.q.protocol != nil && r.Protocol != *f.q.protocol {
		return false
	}
	if f.q.direction != nil && r.Direction != *f.q.direction {
		return false
	}
	if f.q.routed != nil && r.Routed != *f.q.routed {
		return false
	}
	if t := f.q.eventType; t != nil {
		ok := false
		switch *t {
		case 1:
			ok = r.Type == 1 || r.Starts > 0
		case 2:
			ok = r.Type == 2 || r.Ends > 0
		case 3:
			ok = r.Type == 3 || r.Drops > 0
		default:
			ok = r.Type == 0 && r.Starts == 0 && r.Ends == 0 && r.Drops == 0
		}
		if !ok {
			return false
		}
	}
	if f.user != nil && !f.user.match(r.SrcIP, r.SrcResource) && !f.user.match(r.DstIP, r.DstResource) && !f.userPeer[r.PeerID] {
		return false
	}
	if f.source != nil && !f.source.match(r.SrcIP, r.SrcResource) {
		return false
	}
	if f.dest != nil && !f.dest.match(r.DstIP, r.DstResource) {
		return false
	}
	if m := f.search; m != nil {
		hit := strings.Contains(r.SrcIP, m.text) || strings.Contains(r.DstIP, m.text) ||
			m.ips[r.SrcIP] || m.ips[r.DstIP] || m.publicIDs[r.SrcResource] || m.publicIDs[r.DstResource] || m.peerIDs[r.PeerID] ||
			(m.port != nil && ((r.DstPort != nil && *r.DstPort == *m.port) || (r.SrcPort != nil && *r.SrcPort == *m.port)))
		if !hit {
			return false
		}
	}
	return true
}

// String is for logs and tests.
func (f filter) String() string {
	c, a := f.sql()
	return fmt.Sprintf("%s %v", c, a)
}
