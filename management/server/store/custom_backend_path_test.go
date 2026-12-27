package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
)

// [custom] backend path: stored and loaded, and added to a database that was created without it.
func TestBackendPath_SqliteUpgradeAndRoundtrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	old, err := NewSqliteStore(ctx, dir, nil, false)
	require.NoError(t, err)
	account := newAccountWithId(ctx, "acc", "user", "")
	require.NoError(t, old.SaveAccount(ctx, account))
	svc := &rpservice.Service{
		ID: "svc", AccountID: account.Id, Name: "app", Domain: "app.example", ProxyCluster: "c.example",
		Enabled: true, Mode: rpservice.ModeHTTP,
		Targets: []*rpservice.Target{{
			AccountID: account.Id, ServiceID: "svc", TargetId: "res", TargetType: rpservice.TargetTypeHost,
			Host: "10.0.0.5", Port: 3009, Protocol: "http", Enabled: true,
		}},
	}
	require.NoError(t, old.CreateService(ctx, svc))
	require.NoError(t, old.db.Migrator().DropColumn(&rpservice.Target{}, "backend_path"))
	require.False(t, old.db.Migrator().HasColumn(&rpservice.Target{}, "backend_path"))
	require.NoError(t, old.Close(ctx))

	upgraded, err := NewSqliteStore(ctx, dir, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = upgraded.Close(ctx) })

	got, err := upgraded.GetServiceByID(ctx, LockingStrengthNone, account.Id, "svc")
	require.NoError(t, err)
	require.Len(t, got.Targets, 1)
	assert.Empty(t, got.Targets[0].Options.BackendPath, "existing targets keep upstream behaviour")

	got.Targets[0].Options.BackendPath = "/study"
	require.NoError(t, upgraded.UpdateService(ctx, got))
	got, err = upgraded.GetServiceByID(ctx, LockingStrengthNone, account.Id, "svc")
	require.NoError(t, err)
	require.Len(t, got.Targets, 1)
	assert.Equal(t, "/study", got.Targets[0].Options.BackendPath)

	loaded, err := upgraded.GetAccount(ctx, account.Id)
	require.NoError(t, err)
	require.Len(t, loaded.Services, 1)
	assert.Equal(t, "/study", loaded.Services[0].Targets[0].Options.BackendPath)
}
