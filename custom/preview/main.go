// Command preview serves the embedded IdP pages on localhost: the real login, error and
// device flow through the same code path as netbird-server (EmbeddedIdPConfig -> Dex with
// the templates from idp/dex/web), plus every template rendered with sample data under
// /render/. It exists to look at template changes without deploying.
//
//	go run ./custom/preview
//
// Everything lives in a temporary directory that is removed on exit. The demo account
// below exists only in that throwaway database.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/netbirdio/netbird/management/server/idp"
)

const (
	demoEmail    = "demo@example.com"
	demoPassword = "preview-only-0000"
)

var indexTmpl = template.Must(template.New("index").Parse(`<!doctype html>
<meta charset="utf-8"><title>IdP page preview</title>
<style>body{font:15px/1.6 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}code{background:#eee;padding:.1em .3em;border-radius:4px}</style>
<h1>IdP page preview</h1>
<h2>Real flow</h2>
<p>Served by the embedded IdP itself. Demo account: <code>{{.Email}}</code> / <code>{{.Password}}</code></p>
<ul>
  <li><a href="{{.Login}}">Login</a> (wrong password shows the error state)</li>
  <li><a href="{{.Error}}">Error page</a></li>
  <li><a href="/oauth2/device">Device flow</a></li>
</ul>
<h2>Every template with sample data</h2>
<ul>
  {{range .Cases}}<li><a href="/render/{{.}}">{{.}}</a></li>
  {{end}}
</ul>
<p>Templates are embedded at build time: restart after editing <code>idp/dex/web</code>.</p>
`))

func main() {
	addr := flag.String("addr", "localhost:8765", "listen address (keep it on localhost)")
	flag.Parse()

	if err := run(*addr); err != nil {
		log.Fatal(err)
	}
}

func run(addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dir, err := os.MkdirTemp("", "nb-idp-preview-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	base := "http://" + addr
	mgr, err := idp.NewEmbeddedIdPManager(ctx, &idp.EmbeddedIdPConfig{
		Enabled: true,
		Issuer:  base + "/oauth2",
		Storage: idp.EmbeddedStorageConfig{
			Type:   "sqlite3",
			Config: idp.EmbeddedStorageTypeConfig{File: filepath.Join(dir, "idp.db")},
		},
		DashboardRedirectURIs: []string{base + "/done"},
	}, nil)
	if err != nil {
		return fmt.Errorf("start embedded IdP: %w", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mgr.Stop(stopCtx)
	}()

	if _, err := mgr.CreateUserWithPassword(ctx, demoEmail, demoPassword, "Demo User"); err != nil {
		return fmt.Errorf("create demo user: %w", err)
	}

	authURL := func(clientID string) string {
		q := url.Values{
			"client_id":     {clientID},
			"redirect_uri":  {base + "/done"},
			"response_type": {"code"},
			"scope":         {"openid profile email"},
			"state":         {"preview"},
		}
		return "/oauth2/auth?" + q.Encode()
	}

	mux := http.NewServeMux()
	mux.Handle("/oauth2/", mgr.Handler())
	render, err := renderHandler()
	if err != nil {
		return err
	}
	mux.Handle("/render/{name}", render)
	mux.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><p>Login completed. <a href="/">Back</a></p>`)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = indexTmpl.Execute(w, map[string]any{
			"Email":    demoEmail,
			"Password": demoPassword,
			"Login":    authURL(idp.StaticClientDashboard),
			"Error":    authURL("no-such-client"),
			"Cases":    renderCaseNames(),
		})
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("IdP page preview on %s", base)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
