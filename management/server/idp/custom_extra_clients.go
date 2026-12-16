package idp

// [custom] extra OIDC clients
//
// The embedded IdP only knows NetBird's own clients (dashboard, CLI). Other
// applications that should sign users in with their NetBird account (for
// example a Proxmox VE OpenID realm) need a client of their own. They are read
// from a JSON file named by NB_IDP_EXTRA_CLIENTS_FILE on the netbird-server
// container:
//
//	[
//	  {
//	    "id": "pve",
//	    "name": "Proxmox VE",
//	    "secret": "<at least 32 random characters>",
//	    "redirectURIs": ["https://pve.example.com/callback"]
//	  }
//	]
//
// Extra clients are confidential (they must send their secret), follow the
// account's MFA setting like NetBird's own clients, and are never accepted as
// an audience by the management API: their tokens only work for the
// application itself. A client removed from the file is deleted from the IdP
// at the next start. An invalid file stops the server.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/netbirdio/dex/storage"
)

// ExtraClientsEnv names the JSON file with the extra clients.
const ExtraClientsEnv = "NB_IDP_EXTRA_CLIENTS_FILE"

const extraClientMinSecret = 32

var extraClientIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type extraClientEntry struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Secret       string   `json:"secret"`
	RedirectURIs []string `json:"redirectURIs"`
}

var (
	extraClientsOnce sync.Once
	extraClients     []storage.Client
	extraClientsErr  error
)

// LoadExtraClients returns the extra clients from NB_IDP_EXTRA_CLIENTS_FILE
// (none when it is unset). The file is read once per process.
func LoadExtraClients() ([]storage.Client, error) {
	extraClientsOnce.Do(func() {
		extraClients, extraClientsErr = loadExtraClients(os.Getenv(ExtraClientsEnv))
	})
	return extraClients, extraClientsErr
}

// ExtraClientIDs returns the IDs of the extra clients, or none if the file
// cannot be read (LoadExtraClients reports that error at startup).
func ExtraClientIDs() []string {
	clients, err := LoadExtraClients()
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(clients))
	for _, c := range clients {
		ids = append(ids, c.ID)
	}
	return ids
}

func loadExtraClients(path string) ([]storage.Client, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ExtraClientsEnv, err)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("%s: %s is readable by others (mode %v); it holds client secrets", ExtraClientsEnv, path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ExtraClientsEnv, err)
	}
	return parseExtraClients(raw)
}

func parseExtraClients(raw []byte) ([]storage.Client, error) {
	var entries []extraClientEntry
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", ExtraClientsEnv, err)
	}
	seen := map[string]bool{StaticClientDashboard: true, StaticClientCLI: true}
	clients := make([]storage.Client, 0, len(entries))
	for i, e := range entries {
		if !extraClientIDPattern.MatchString(e.ID) {
			return nil, fmt.Errorf("%s: client %d: id %q must be lower-case letters, digits, '.', '_' or '-'", ExtraClientsEnv, i, e.ID)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("%s: client id %q is used twice or by NetBird itself", ExtraClientsEnv, e.ID)
		}
		seen[e.ID] = true
		if len(e.Secret) < extraClientMinSecret {
			return nil, fmt.Errorf("%s: client %q: secret must have at least %d characters", ExtraClientsEnv, e.ID, extraClientMinSecret)
		}
		if len(e.RedirectURIs) == 0 {
			return nil, fmt.Errorf("%s: client %q: at least one redirect URI is needed", ExtraClientsEnv, e.ID)
		}
		for _, u := range e.RedirectURIs {
			if err := checkExtraRedirectURI(u); err != nil {
				return nil, fmt.Errorf("%s: client %q: %w", ExtraClientsEnv, e.ID, err)
			}
		}
		name := strings.TrimSpace(e.Name)
		if name == "" {
			name = e.ID
		}
		clients = append(clients, storage.Client{
			ID:           e.ID,
			Name:         name,
			Secret:       e.Secret,
			RedirectURIs: append([]string(nil), e.RedirectURIs...),
			Public:       false,
		})
	}
	return clients, nil
}

func checkExtraRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect URI %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("redirect URI %q must be an absolute https URL", raw)
	}
	if u.Fragment != "" || u.User != nil {
		return fmt.Errorf("redirect URI %q must not have a fragment or user info", raw)
	}
	return nil
}
