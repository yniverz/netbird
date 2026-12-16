package dex

// [custom] extra OIDC clients
//
// NetBird's own clients are public (no secret). Confidential clients only come
// from the fork's extra-client file (NB_IDP_EXTRA_CLIENTS_FILE), so a stored
// confidential client that is no longer configured was removed from that file
// and must stop working: it is deleted here at startup.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/netbirdio/dex/storage"
)

func pruneConfidentialClients(ctx context.Context, stor storage.Storage, configured []storage.Client) error {
	keep := make(map[string]bool, len(configured))
	for _, c := range configured {
		keep[c.ID] = true
	}
	stored, err := stor.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("failed to list clients: %w", err)
	}
	for _, c := range stored {
		if keep[c.ID] || c.Public || c.Secret == "" {
			continue
		}
		if err := stor.DeleteClient(ctx, c.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("failed to delete removed client %s: %w", c.ID, err)
		}
		slog.Default().Info("embedded IdP: deleted client no longer configured", "client", c.ID)
	}
	return nil
}
