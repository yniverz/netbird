// Package proxyinstances ([custom]) lists the reverse proxy instances of an account by their embedded NetBird
// peers. Upstream hides those peers from /api/peers and the proxies table only holds the address management
// sees them connect from; the peers' system meta holds the network addresses of the host each instance runs
// on – what a monitoring tool needs to find the box behind a proxy cluster. Read-only.
package proxyinstances

import (
	"net/http"
	"sort"
	"time"

	"github.com/gorilla/mux"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

// Address is one network address of the instance's host.
type Address struct {
	IP  string `json:"ip"` // prefix, e.g. 10.0.0.5/24
	MAC string `json:"mac,omitempty"`
}

// Instance is one reverse proxy instance.
type Instance struct {
	Cluster      string    `json:"cluster"`
	PeerID       string    `json:"peer_id"`
	Name         string    `json:"name"`
	Hostname     string    `json:"hostname"`
	IP           string    `json:"ip"` // its NetBird address
	Addresses    []Address `json:"addresses"`
	ConnectionIP string    `json:"connection_ip,omitempty"`
	Connected    bool      `json:"connected"`
	LastSeen     time.Time `json:"last_seen,omitzero"`
}

// RegisterEndpoints adds GET /proxy-instances to the API router (prefix /api). Any user who may read the
// account's services may read it (auditors included).
func RegisterEndpoints(router *mux.Router, st store.Store, perms permissions.Manager) {
	router.HandleFunc("/proxy-instances", func(w http.ResponseWriter, r *http.Request) {
		userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		ok, _, err := perms.ValidateUserPermissions(r.Context(), userAuth.AccountId, userAuth.UserId, modules.Services, operations.Read)
		if err != nil {
			util.WriteError(r.Context(), status.NewPermissionValidationError(err), w)
			return
		}
		if !ok {
			util.WriteError(r.Context(), status.NewPermissionDeniedError(), w)
			return
		}
		peers, err := st.GetAccountPeers(r.Context(), store.LockingStrengthNone, userAuth.AccountId, "", "", "")
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		util.WriteJSONObject(r.Context(), w, List(peers))
	}).Methods("GET", "OPTIONS")
}

// List turns the account's peers into its proxy instances (embedded proxy peers only).
func List(peers []*nbpeer.Peer) []Instance {
	out := []Instance{}
	for _, p := range peers {
		if p == nil || !p.ProxyMeta.Embedded {
			continue
		}
		in := Instance{Cluster: p.ProxyMeta.Cluster, PeerID: p.ID, Name: p.Name, Hostname: p.Meta.Hostname, Addresses: []Address{}}
		if p.IP.IsValid() {
			in.IP = p.IP.String()
		}
		for _, a := range p.Meta.NetworkAddresses {
			if a.NetIP.IsValid() {
				in.Addresses = append(in.Addresses, Address{IP: a.NetIP.String(), MAC: a.Mac})
			}
		}
		if p.Location.ConnectionIP != nil {
			in.ConnectionIP = p.Location.ConnectionIP.String()
		}
		if p.Status != nil {
			in.Connected, in.LastSeen = p.Status.Connected, p.Status.LastSeen
		}
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cluster != out[j].Cluster {
			return out[i].Cluster < out[j].Cluster
		}
		return out[i].Name < out[j].Name
	})
	return out
}
