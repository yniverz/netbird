package server

// [custom] flow logging: wires management/internals/custom/flowlog into the server -
// flow.FlowService on the gRPC server and the traffic events / topology endpoints on the
// API router. Called from NewServer via one hook line.

import (
	"context"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/custom/flowlog"
)

func (s *BaseServer) registerCustomFlowLogging() {
	s.AfterInit(func(s *BaseServer) {
		s.SettingsManager() // creates the flow settings manager (hook in SettingsManager)
		settings := flowlog.Active()
		if settings == nil {
			return
		}
		accountManager := s.AccountManager()
		svc, err := flowlog.NewService(settings, flowlog.Options{
			DataDir:   s.Config.Datadir,
			Store:     s.Store(),
			Geo:       s.GeoLocationManager(),
			DNSDomain: s.DNSDomain(),
			Users:     flowlog.UsersFromAccountManager(accountManager.GetUsersFromAccount),
		})
		if err != nil {
			log.Errorf("flow logging: receiver disabled: %v", err)
			return
		}
		s.OnStop(svc.Close)
		svc.RegisterGRPC(s.GRPCServer())
		flowlog.RegisterEndpoints(s.ApiRouter(), svc, s.PermissionsManager())
		log.WithContext(context.Background()).Info("flow logging: FlowService and traffic event endpoints registered")
	})
}
