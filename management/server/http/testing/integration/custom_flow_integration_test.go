//go:build integration

package integration

// [custom] flow logging: account settings through the real accounts handler and account
// manager, with the settings manager wrapped like the server does (modules.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/management-integrations/integrations"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/custom/flowlog"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	ephemeral_manager "github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/http/handlers/accounts"
	"github.com/netbirdio/netbird/management/server/http/testing/testing_tools"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	nbstore "github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/users"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/util"
)

func Test_CustomFlow_AccountSettings(t *testing.T) {
	t.Setenv("NB_FLOW_URL", "https://mgmt.example.com:443")

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	store, cleanup, err := nbstore.NewTestStoreFromSQL(ctx, "../testdata/accounts.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	metrics, err := telemetry.NewDefaultAppMetrics(ctx)
	require.NoError(t, err)

	userManager := users.NewManager(store)
	permissionsManager := permissions.NewManager(store)
	extra := flowlog.WrapExtraSettings(integrations.NewManager(&activity.InMemoryEventStore{}), store)
	_, wrapped := extra.(*flowlog.SettingsManager)
	require.True(t, wrapped, "settings manager must be wrapped")
	settingsManager := settings.NewManager(store, userManager, extra, permissionsManager, settings.IdpConfig{})
	peerLiveness := peerlivenesstest.NewStarted(t, store)
	peersManager := peers.NewManager(store, permissionsManager, peerLiveness)
	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)
	peersUpdateManager := update_channel.NewPeersUpdateManager(nil)
	updates := peersUpdateManager.CreateChannel(ctx, testing_tools.TestPeerId)
	nmc := controller.NewController(ctx, store, metrics, peersUpdateManager, server.NewAccountRequestBuffer(ctx, store),
		server.MockIntegratedValidator{}, settingsManager, "", ephemeral_manager.NewEphemeralManager(store, peersManager), &config.Config{}, nil)
	am, err := server.BuildManager(ctx, nil, store, nmc, job.NewJobManager(nil, store, peersManager), nil, "",
		&activity.InMemoryEventStore{}, &geolocation.Mock{}, false, server.MockIntegratedValidator{}, metrics, settingsManager,
		permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)

	// The credentials refresh loop the gRPC server starts for every connected peer.
	secrets, err := nbgrpc.NewTimeBasedAuthSecretsManager(peersUpdateManager, nil,
		&config.Relay{Addresses: []string{"rels://relay.example.com:443"}, CredentialsTTL: util.Duration{Duration: 24 * time.Hour}, Secret: "relay-secret"},
		settingsManager, groups.NewManager(store, permissionsManager, am))
	require.NoError(t, err)
	secrets.SetupRefresh(ctx, testing_tools.TestAccountId, testing_tools.TestPeerId, nbgrpc.PeerAuthKeys{})
	t.Cleanup(func() { secrets.CancelRefresh(testing_tools.TestPeerId) })

	router := mux.NewRouter().PathPrefix("/api").Subrouter()
	accounts.AddEndpoints(am, settingsManager, router)
	do := func(method, path string, body any) (int, *api.Account) {
		var buf bytes.Buffer
		if body != nil {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
		req := httptest.NewRequest(method, path, &buf)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: testing_tools.TestAccountId, UserId: testing_tools.TestOwnerId})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		var acc api.Account
		if method == "GET" {
			var list []api.Account
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
			require.Len(t, list, 1)
			acc = list[0]
		} else {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &acc))
		}
		return rec.Code, &acc
	}

	// Defaults from the environment.
	code, acc := do("GET", "/api/accounts", nil)
	require.Equal(t, 200, code)
	require.NotNil(t, acc.Settings.Extra)
	assert.True(t, acc.Settings.Extra.NetworkTrafficLogsEnabled)
	assert.Empty(t, acc.Settings.Extra.NetworkTrafficLogsGroups, "all peers report")
	require.NotNil(t, acc.Settings.Extra.NetworkTrafficIntervalSeconds)
	assert.Equal(t, 60, *acc.Settings.Extra.NetworkTrafficIntervalSeconds)

	// The dashboard sends the settings back with one change.
	put := api.AccountRequest{Settings: acc.Settings}
	iv := 30
	put.Settings.Extra.NetworkTrafficIntervalSeconds = &iv
	put.Settings.Extra.NetworkTrafficRetentionDays = nil // omitted = keep
	code, acc = do("PUT", "/api/accounts/"+testing_tools.TestAccountId, put)
	require.Equal(t, 200, code)
	assert.Equal(t, 30, *acc.Settings.Extra.NetworkTrafficIntervalSeconds)
	require.NotNil(t, acc.Settings.Extra.NetworkTrafficRetentionDays)
	assert.Equal(t, 7, *acc.Settings.Extra.NetworkTrafficRetentionDays)

	// Network map updates carry no NetbirdConfig; the peer's credentials refresh loop pushes the
	// new FlowConfig right away (relay TTL is 24 h here, so only the change notification can do it).
	deadline := time.After(5 * time.Second)
	for {
		var msg *network_map.UpdateMessage
		select {
		case msg = <-updates:
		case <-deadline:
			t.Fatal("no FlowConfig push after the flow settings change")
		}
		flow := msg.Update.GetNetbirdConfig().GetFlow()
		if flow == nil {
			continue // the network map update
		}
		assert.Equal(t, network_map.MessageTypeControlConfig, msg.MessageType)
		assert.True(t, flow.Enabled)
		assert.Equal(t, 30*time.Second, flow.Interval.AsDuration())
		assert.Equal(t, testing_tools.TestPeerId+".30", flow.TokenPayload)
		assert.Equal(t, "https://mgmt.example.com:443", flow.Url)
		assert.NotNil(t, msg.Update.GetNetbirdConfig().GetRelay(), "the usual relay refresh carries it")
		break
	}

	// Persisted.
	code, acc = do("GET", "/api/accounts", nil)
	require.Equal(t, 200, code)
	assert.Equal(t, 30, *acc.Settings.Extra.NetworkTrafficIntervalSeconds)

	// Invalid values are refused before anything is saved.
	bad := 5
	put = api.AccountRequest{Settings: acc.Settings}
	put.Settings.Extra.NetworkTrafficIntervalSeconds = &bad
	code, _ = do("PUT", "/api/accounts/"+testing_tools.TestAccountId, put)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	_, acc = do("GET", "/api/accounts", nil)
	assert.Equal(t, 30, *acc.Settings.Extra.NetworkTrafficIntervalSeconds)
}
