package flowlog

import (
	"context"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/store"
)

// Service is the receiver, storage and read side of flow logging.
type Service struct {
	settings *SettingsManager
	store    store.Store
	flows    *Store
	hub      *hub
	receiver *receiver
	enricher *enricher
	cancel   context.CancelFunc
	done     chan struct{}
}

// Options configure NewService.
type Options struct {
	DataDir   string
	Store     store.Store
	Geo       geolocation.Geolocation // may be nil
	Users     UsersFunc               // may be nil (store users are used then)
	DNSDomain string                  // default peer DNS domain
}

// NewService opens flows.db and starts the writer and the retention/rollup jobs.
func NewService(settings *SettingsManager, o Options) (*Service, error) {
	if settings == nil {
		return nil, fmt.Errorf("flow settings are not available")
	}
	flows, err := OpenStore(o.DataDir)
	if err != nil {
		return nil, err
	}
	h := newHub()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		settings: settings, store: o.Store, flows: flows, hub: h,
		receiver: newReceiver(settings, o.Store, flows, h),
		enricher: newEnricher(o.Store, o.Geo, o.Users, o.DNSDomain),
		cancel:   cancel, done: make(chan struct{}),
	}
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		s.receiver.writer(ctx)
	}()
	go func() {
		defer close(s.done)
		s.jobs(ctx)
		<-writerDone
	}()
	return s, nil
}

// RegisterGRPC registers flow.FlowService on management's gRPC server.
func (s *Service) RegisterGRPC(reg grpc.ServiceRegistrar) {
	flowproto.RegisterFlowServiceServer(reg, s.receiver)
}

// Close stops the jobs, stores what is queued and closes flows.db.
func (s *Service) Close() {
	s.cancel()
	<-s.done
	if err := s.flows.Close(); err != nil {
		log.Debugf("flow logging: close flows.db: %v", err)
	}
}

// jobs runs retention and the hourly rollup every 10 minutes.
func (s *Service) jobs(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		s.housekeeping(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) housekeeping(ctx context.Context, now time.Time) {
	if n, err := s.flows.Rollup(ctx, now, 10*time.Minute); err != nil {
		log.Warnf("flow logging: hourly rollup: %v", err)
	} else if n > 0 {
		log.Debugf("flow logging: hourly rollup wrote %d rows", n)
	}
	accounts, err := s.flows.Accounts(ctx)
	if err != nil {
		log.Warnf("flow logging: retention: %v", err)
		return
	}
	for _, acc := range accounts {
		set, err := s.settings.Load(ctx, acc)
		if err != nil {
			continue
		}
		if n, err := s.flows.DeleteOlderThan(ctx, acc, now.AddDate(0, 0, -set.RetentionDays)); err != nil {
			log.Warnf("flow logging: retention: %v", err)
		} else if n > 0 {
			log.Infof("flow logging: deleted %d traffic events older than %d days", n, set.RetentionDays)
		}
		if _, err := s.flows.DeleteRollupOlderThan(ctx, acc, now.AddDate(0, 0, -set.RollupDays)); err != nil {
			log.Warnf("flow logging: rollup retention: %v", err)
		}
	}
}
