package server

// [custom] proxy instances: GET /api/proxy-instances (management/internals/custom/proxyinstances). Called from
// NewServer via one hook line.

import "github.com/netbirdio/netbird/management/internals/custom/proxyinstances"

func (s *BaseServer) registerCustomProxyInstances() {
	s.AfterInit(func(s *BaseServer) {
		proxyinstances.RegisterEndpoints(s.ApiRouter(), s.Store(), s.PermissionsManager())
	})
}
