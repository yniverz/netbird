package idp

// [custom] extra OIDC clients

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func resetExtraClients(t *testing.T) {
	t.Helper()
	extraClientsOnce = sync.Once{}
	extraClients, extraClientsErr = nil, nil
	t.Cleanup(func() {
		extraClientsOnce = sync.Once{}
		extraClients, extraClientsErr = nil, nil
	})
}

func writeClientsFile(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "clients.json")
	require.NoError(t, os.WriteFile(p, []byte(body), mode))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

func TestExtraClients_Parse(t *testing.T) {
	clients, err := parseExtraClients([]byte(`[{"id":"pve","name":"Proxmox VE","secret":"` + testSecret + `","redirectURIs":["https://pve.example.com/cb"]}]`))
	require.NoError(t, err)
	require.Len(t, clients, 1)
	c := clients[0]
	require.Equal(t, "pve", c.ID)
	require.Equal(t, "Proxmox VE", c.Name)
	require.Equal(t, testSecret, c.Secret)
	require.False(t, c.Public)
	require.Equal(t, []string{"https://pve.example.com/cb"}, c.RedirectURIs)
}

func TestExtraClients_Rejects(t *testing.T) {
	cases := map[string]string{
		"short secret":   `[{"id":"pve","secret":"short","redirectURIs":["https://a/cb"]}]`,
		"bad id":         `[{"id":"PVE!","secret":"` + testSecret + `","redirectURIs":["https://a/cb"]}]`,
		"netbird id":     `[{"id":"netbird-dashboard","secret":"` + testSecret + `","redirectURIs":["https://a/cb"]}]`,
		"duplicate":      `[{"id":"a","secret":"` + testSecret + `","redirectURIs":["https://a/cb"]},{"id":"a","secret":"` + testSecret + `","redirectURIs":["https://a/cb"]}]`,
		"no redirect":    `[{"id":"pve","secret":"` + testSecret + `"}]`,
		"http redirect":  `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["http://a/cb"]}]`,
		"relative":       `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["/cb"]}]`,
		"fragment":       `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["https://a/cb#x"]}]`,
		"unknown field":  `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["https://a/cb"],"public":true}]`,
		"not json array": `{"id":"pve"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseExtraClients([]byte(body))
			require.Error(t, err)
			require.NotContains(t, err.Error(), testSecret, "errors must not show the secret")
		})
	}
}

func TestExtraClients_FileMode(t *testing.T) {
	body := `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["https://a/cb"]}]`
	_, err := loadExtraClients(writeClientsFile(t, body, 0o644))
	require.Error(t, err)
	require.Contains(t, err.Error(), "readable by others")

	clients, err := loadExtraClients(writeClientsFile(t, body, 0o640))
	require.NoError(t, err)
	require.Len(t, clients, 1)

	clients, err = loadExtraClients("")
	require.NoError(t, err)
	require.Empty(t, clients)

	_, err = loadExtraClients(filepath.Join(t.TempDir(), "missing.json"))
	require.Error(t, err)
}

func TestExtraClients_InYAMLConfigNotInAudiences(t *testing.T) {
	resetExtraClients(t)
	body := `[{"id":"pve","secret":"` + testSecret + `","redirectURIs":["https://pve.example.com/cb"]}]`
	t.Setenv(ExtraClientsEnv, writeClientsFile(t, body, 0o600))

	cfg := &EmbeddedIdPConfig{Issuer: "https://idp.example.com/oauth2"}
	cfg.Storage.Type = "sqlite3"
	cfg.Storage.Config.File = filepath.Join(t.TempDir(), "idp.db")
	y, err := cfg.ToYAMLConfig()
	require.NoError(t, err)

	var ids []string
	for _, c := range y.StaticClients {
		ids = append(ids, c.ID)
	}
	require.Equal(t, []string{StaticClientDashboard, StaticClientCLI, "pve"}, ids)
	require.Equal(t, []string{"pve"}, ExtraClientIDs())

	// Tokens of extra clients must never be accepted by the management API.
	m := &EmbeddedIdPManager{}
	require.NotContains(t, m.GetClientIDs(), "pve")
}

func TestExtraClients_InvalidFileStopsConfig(t *testing.T) {
	resetExtraClients(t)
	t.Setenv(ExtraClientsEnv, writeClientsFile(t, `[{"id":"pve","secret":"x"}]`, 0o600))

	cfg := &EmbeddedIdPConfig{Issuer: "https://idp.example.com/oauth2"}
	cfg.Storage.Type = "sqlite3"
	cfg.Storage.Config.File = filepath.Join(t.TempDir(), "idp.db")
	_, err := cfg.ToYAMLConfig()
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), ExtraClientsEnv))
	require.Empty(t, ExtraClientIDs())
}
