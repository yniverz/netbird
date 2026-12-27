package service

// [custom] backend path: lets an HTTP target name a path on the backend that every request is
// placed under (public /page -> backend /app/page). The reverse proxy already joins the path of
// the target URL with the request path; upstream's management only never fills it in.

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

const maxBackendPathLen = 512

// normalizeBackendPath returns the stored form of a backend path: "" for none (empty or "/"),
// otherwise an absolute path without a trailing slash. Anything that could leave the path or turn
// into another part of the URL is refused.
func normalizeBackendPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "", nil
	}
	if len(p) > maxBackendPathLen {
		return "", fmt.Errorf("backend_path exceeds maximum length of %d", maxBackendPathLen)
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("backend_path %q must start with /", p)
	}
	for _, r := range p {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`?#%\;`, r) {
			return "", fmt.Errorf("backend_path %q contains the invalid character %q", p, r)
		}
	}
	p = strings.TrimSuffix(p, "/")
	if path.Clean(p) != p {
		return "", fmt.Errorf(`backend_path %q must not contain empty, "." or ".." segments`, p)
	}
	return p, nil
}

// validateBackendPath normalizes the option in place.
func validateBackendPath(idx int, opts *TargetOptions) error {
	p, err := normalizeBackendPath(opts.BackendPath)
	if err != nil {
		return fmt.Errorf("target %d: %w", idx, err)
	}
	opts.BackendPath = p
	return nil
}

func validateNoBackendPath(opts TargetOptions) error {
	if opts.BackendPath != "" {
		return errors.New("backend_path is not supported for L4 services")
	}
	return nil
}

// backendURLPath is the path of the target URL sent to the proxy.
func backendURLPath(opts TargetOptions) string {
	if opts.BackendPath == "" {
		return "/"
	}
	return opts.BackendPath
}
