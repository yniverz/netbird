package flowlog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const pingEvery = 25 * time.Second

type handlers struct {
	svc         *Service
	permissions permissions.Manager
}

// RegisterEndpoints adds the traffic events and topology endpoints to the API router (prefix /api).
func RegisterEndpoints(router *mux.Router, svc *Service, perms permissions.Manager) {
	h := &handlers{svc: svc, permissions: perms}
	router.HandleFunc("/events/network-traffic", h.list).Methods("GET", "OPTIONS")
	router.HandleFunc("/events/network-traffic/stream", h.stream).Methods("GET", "OPTIONS")
	router.HandleFunc("/events/network-traffic/timeline", h.timeline).Methods("GET", "OPTIONS")
	router.HandleFunc("/events/network-traffic/aggregate", h.aggregate).Methods("GET", "OPTIONS")
	router.HandleFunc("/topology", h.topology).Methods("GET", "OPTIONS")
}

func (h *handlers) authorize(r *http.Request, module modules.Module) (accountID, userID string, err error) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		return "", "", err
	}
	ok, _, err := h.permissions.ValidateUserPermissions(r.Context(), userAuth.AccountId, userAuth.UserId, module, operations.Read)
	if err != nil {
		return "", "", status.NewPermissionValidationError(err)
	}
	if !ok {
		return "", "", status.NewPermissionDeniedError()
	}
	return userAuth.AccountId, userAuth.UserId, nil
}

func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	accountID, userID, err := h.authorize(r, modules.Events)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	q, err := parseQuery(r, true)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	resp, err := h.svc.ListEvents(r.Context(), accountID, userID, q)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

// ListEvents serves one page of events.
func (s *Service) ListEvents(ctx context.Context, accountID, userID string, q query) (*api.NetworkTrafficEventsResponse, error) {
	snap, err := s.enricher.get(ctx, accountID, userID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "load account data: %v", err)
	}
	where, args := snap.newFilter(q).sql()
	rows, total, err := s.flows.Query(ctx, where, args, q.pageSize, (q.page-1)*q.pageSize)
	if err != nil {
		return nil, status.Errorf(status.Internal, "query traffic events: %v", err)
	}
	resp := &api.NetworkTrafficEventsResponse{
		Data: make([]api.NetworkTrafficEvent, 0, len(rows)), Page: q.page, PageSize: q.pageSize,
		TotalRecords: total, TotalPages: (total + q.pageSize - 1) / q.pageSize,
	}
	for _, row := range rows {
		resp.Data = append(resp.Data, s.enricher.event(snap, row))
	}
	return resp, nil
}

// flusher finds a Flush method through the API middlewares' response writer wrappers.
func flusher(w http.ResponseWriter) http.Flusher {
	for i := 0; i < 8; i++ {
		if f, ok := w.(http.Flusher); ok {
			return f
		}
		switch ww := w.(type) {
		case *telemetry.WrappedResponseWriter: // metrics middleware, has no Unwrap
			w = ww.ResponseWriter
		case interface{ Unwrap() http.ResponseWriter }:
			w = ww.Unwrap()
		default:
			return nil
		}
	}
	return nil
}

func (h *handlers) stream(w http.ResponseWriter, r *http.Request) {
	accountID, userID, err := h.authorize(r, modules.Events)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	q, err := parseQuery(r, false)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	fl := flusher(w)
	if fl == nil {
		util.WriteError(r.Context(), status.Errorf(status.Internal, "streaming not supported"), w)
		return
	}
	ctx := r.Context()
	if _, err := h.svc.enricher.get(ctx, accountID, userID); err != nil {
		util.WriteError(ctx, status.Errorf(status.Internal, "load account data: %v", err), w)
		return
	}
	sub := h.svc.hub.subscribe(accountID)
	defer h.svc.hub.unsubscribe(sub)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	fl.Flush()

	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		case rows := <-sub:
			snap, err := h.svc.enricher.get(ctx, accountID, userID)
			if err != nil {
				log.WithContext(ctx).Warnf("traffic stream: %v", err)
				continue
			}
			f := snap.newFilter(q)
			out := make([]api.NetworkTrafficEvent, 0, len(rows))
			for _, row := range rows {
				if f.match(row) {
					out = append(out, h.svc.enricher.event(snap, row))
				}
			}
			if len(out) == 0 {
				continue
			}
			sort.SliceStable(out, func(i, j int) bool { return out[i].Events[0].Timestamp.After(out[j].Events[0].Timestamp) })
			b, err := json.Marshal(out)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: traffic\ndata: %s\n\n", b); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

func (h *handlers) topology(w http.ResponseWriter, r *http.Request) {
	accountID, _, err := h.authorize(r, modules.Peers)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	resp, err := h.svc.Topology(r.Context(), accountID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

// Topology returns the facts other endpoints don't expose: the hidden reverse-proxy peers.
func (s *Service) Topology(ctx context.Context, accountID string) (*api.TopologyResponse, error) {
	peers, err := s.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		return nil, err
	}
	resp := &api.TopologyResponse{ProxyPeers: []api.TopologyProxyPeer{}}
	for _, p := range peers {
		if !p.ProxyMeta.Embedded {
			continue
		}
		pp := api.TopologyProxyPeer{
			Id: p.ID, Name: peerName(p), Cluster: p.ProxyMeta.Cluster, Connected: p.Status != nil && p.Status.Connected,
			CountryCode: p.Location.CountryCode, CityName: p.Location.CityName, NetworkAddresses: []string{},
		}
		if p.IP.IsValid() {
			pp.Ip = p.IP.String()
		}
		if p.Location.ConnectionIP != nil {
			pp.ConnectionIp = p.Location.ConnectionIP.String()
		}
		for _, a := range p.Meta.NetworkAddresses {
			if a.NetIP.IsValid() {
				pp.NetworkAddresses = append(pp.NetworkAddresses, a.NetIP.String())
			}
		}
		resp.ProxyPeers = append(resp.ProxyPeers, pp)
	}
	sort.Slice(resp.ProxyPeers, func(i, j int) bool {
		if resp.ProxyPeers[i].Cluster != resp.ProxyPeers[j].Cluster {
			return resp.ProxyPeers[i].Cluster < resp.ProxyPeers[j].Cluster
		}
		return resp.ProxyPeers[i].Id < resp.ProxyPeers[j].Id
	})
	return resp, nil
}
