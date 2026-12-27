package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func TestBackendPath_Normalize(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "/": "", "  ": "", "/app": "/app", "/app/": "/app", " /a/b ": "/a/b", "/study copy2": "!",
		"/.well-known/x": "/.well-known/x", "/ü": "/ü",
		"app": "!", "/..": "!", "/a/../b": "!", "/./a": "!", "//evil": "!", "/a//b": "!", "/a//": "!",
		"/a?x=1": "!", "/a#x": "!", "/a%2e%2e": "!", `/a\b`: "!", "/a;b": "!", "/a\nb": "!",
		"http://other/": "!", "/" + strings.Repeat("a", maxBackendPathLen): "!",
	} {
		got, err := normalizeBackendPath(in)
		if want == "!" {
			assert.Error(t, err, "%q", in)
			continue
		}
		require.NoError(t, err, "%q", in)
		assert.Equal(t, want, got, "%q", in)
	}
}

func backendPathRequest(backendPath *string) *api.ServiceRequest {
	host := "10.0.0.5"
	return &api.ServiceRequest{
		Name: "app", Domain: "app.example.com", Enabled: true,
		Targets: &[]api.ServiceTarget{{
			TargetId: "res1", TargetType: api.ServiceTargetTargetType("host"), Host: &host, Port: 3009,
			Protocol: "http", Enabled: true,
			Options: &api.ServiceTargetOptions{BackendPath: backendPath},
		}},
	}
}

func TestBackendPath_APIToProxyMapping(t *testing.T) {
	for in, want := range map[string]string{"/study/": "http://10.0.0.5:3009/study", "/": "http://10.0.0.5:3009/"} {
		var s Service
		require.NoError(t, s.FromAPIRequest(backendPathRequest(&in), "acc"))
		require.NoError(t, s.Validate())
		require.Len(t, s.buildPathMappings(), 1)
		assert.Equal(t, want, s.buildPathMappings()[0].Target)
		assert.Equal(t, "/", s.buildPathMappings()[0].Path, "the public prefix is untouched")
	}

	var s Service
	require.NoError(t, s.FromAPIRequest(backendPathRequest(nil), "acc"))
	require.NoError(t, s.Validate())
	assert.Equal(t, "http://10.0.0.5:3009/", s.buildPathMappings()[0].Target, "unset behaves like upstream")
	assert.Nil(t, targetOptionsToAPI(s.Targets[0].Options))
}

func TestBackendPath_ReturnedByAPI(t *testing.T) {
	in := "/study"
	var s Service
	require.NoError(t, s.FromAPIRequest(backendPathRequest(&in), "acc"))
	require.NoError(t, s.Validate())
	out := targetOptionsToAPI(s.Targets[0].Options)
	require.NotNil(t, out)
	require.NotNil(t, out.BackendPath)
	assert.Equal(t, "/study", *out.BackendPath)
}

func TestBackendPath_Refused(t *testing.T) {
	in := "/a/../b"
	var s Service
	require.NoError(t, s.FromAPIRequest(backendPathRequest(&in), "acc"))
	assert.ErrorContains(t, s.Validate(), "backend_path")

	l4 := &Target{TargetId: "x", TargetType: TargetTypeHost, Port: 1, Options: TargetOptions{BackendPath: "/a"}}
	assert.ErrorContains(t, (&Service{Mode: ModeTCP}).validateL4Target(l4), "backend_path")
}
