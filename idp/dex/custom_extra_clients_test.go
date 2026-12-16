package dex

// [custom] extra OIDC clients

import (
	"context"
	"errors"
	"testing"

	"github.com/netbirdio/dex/storage"
	"github.com/stretchr/testify/require"
)

func TestExtraClients_StorageLifecycle(t *testing.T) {
	ctx := context.Background()
	st := openTestStorage(t, t.TempDir())
	defer st.Close()

	dashboard := storage.Client{ID: "netbird-dashboard", Public: true, RedirectURIs: []string{"https://d/cb"}}
	pve := storage.Client{ID: "pve", Secret: "secret-one-0123456789abcdef012345", RedirectURIs: []string{"https://p/cb"}}

	// First start: both created.
	require.NoError(t, initializeStorage(ctx, st, &YAMLConfig{StaticClients: []storage.Client{dashboard, pve}}))
	got, err := st.GetClient(ctx, "pve")
	require.NoError(t, err)
	require.Equal(t, pve.Secret, got.Secret)

	// MFA set at runtime for all clients, like SetMFAEnabled does.
	require.NoError(t, SetClientsMFAChain(ctx, st, []string{"netbird-dashboard", "pve"}, []string{"default-totp"}))

	// Restart with a rotated secret: the new secret is stored.
	pve.Secret = "secret-two-0123456789abcdef012345"
	require.NoError(t, initializeStorage(ctx, st, &YAMLConfig{StaticClients: []storage.Client{dashboard, pve}}))
	got, err = st.GetClient(ctx, "pve")
	require.NoError(t, err)
	require.Equal(t, pve.Secret, got.Secret)

	// A public client that is not configured (upstream's business) stays.
	require.NoError(t, st.CreateClient(ctx, storage.Client{ID: "other-public", Public: true}))

	// Restart without the extra client: it is deleted, the public ones stay.
	require.NoError(t, initializeStorage(ctx, st, &YAMLConfig{StaticClients: []storage.Client{dashboard}}))
	_, err = st.GetClient(ctx, "pve")
	require.True(t, errors.Is(err, storage.ErrNotFound))
	_, err = st.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	_, err = st.GetClient(ctx, "other-public")
	require.NoError(t, err)
}
