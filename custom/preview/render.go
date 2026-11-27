package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html/template"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"sort"

	"github.com/Masterminds/sprig/v3"

	"github.com/netbirdio/netbird/idp/dex/web"
)

// Most pages cannot be reached by clicking through a local flow (approval is skipped by
// NetBird, MFA and SSO connectors need setup). renderCases renders each template directly
// with sample data, using the same function set Dex gives the templates.

type renderCase struct {
	tmpl string
	data map[string]any
}

func connector(id, name string) map[string]any {
	return map[string]any{"ID": id, "Name": name, "URL": template.URL("#" + id), "Type": id}
}

var renderCases = map[string]renderCase{
	"login-all": {"login.html", map[string]any{"Connectors": []map[string]any{
		connector("local", "Email"),
		connector("google", "Google"), connector("github", "GitHub"), connector("microsoft", "Microsoft"),
		connector("entra", "Entra ID"), connector("azure", "Azure AD"), connector("okta", "Okta"),
		connector("jumpcloud", "JumpCloud"), connector("pocketid", "Pocket ID"), connector("zitadel", "Zitadel"),
		connector("authentik", "Authentik"), connector("keycloak", "Keycloak"), connector("oidc", "Company SSO"),
	}}},
	"login-mixed": {"login.html", map[string]any{"Connectors": []map[string]any{
		connector("local", "Email"), connector("google", "Google"), connector("github", "GitHub"), connector("microsoft", "Microsoft"),
	}}},
	"login-sso-only": {"login.html", map[string]any{"Connectors": []map[string]any{
		connector("google", "Google"), connector("github", "GitHub"),
	}}},
	"login-local-only": {"login.html", map[string]any{"Connectors": []map[string]any{connector("local", "Email")}}},

	"password":          {"password.html", map[string]any{"PostURL": "#", "UsernamePrompt": "Email Address"}},
	"password-invalid":  {"password.html", map[string]any{"PostURL": "#", "UsernamePrompt": "Email Address", "Username": demoEmail, "Invalid": true}},
	"password-username": {"password.html", map[string]any{"PostURL": "#", "UsernamePrompt": "Username", "BackLink": "/render/login-mixed"}},

	"totp":         {"totp_verify.html", map[string]any{"PostURL": "#", "QRCode": ""}},
	"totp-invalid": {"totp_verify.html", map[string]any{"PostURL": "#", "QRCode": "", "Invalid": true}},
	"totp-enroll":  {"totp_verify.html", map[string]any{"PostURL": "#", "QRCode": sampleQR()}},

	"device":         {"device.html", map[string]any{"PostURL": "#"}},
	"device-invalid": {"device.html", map[string]any{"PostURL": "#", "UserCode": "ABCD-EFGH", "Invalid": true}},
	"device-success": {"device_success.html", map[string]any{"ClientName": "NetBird CLI"}},

	// Dex passes AuthReqID; the upstream template reads ReqID. Both are set so the page renders here.
	"approval": {"approval.html", map[string]any{"Client": "Example App", "User": demoEmail, "AuthReqID": "sample", "ReqID": "sample"}},
	"oob":      {"oob.html", map[string]any{"Code": "k4x9-2mfa-71qe-zz0p"}},
	"error":    {"error.html", map[string]any{"ErrType": "Bad Request", "ErrMsg": "Invalid client_id provided."}},

	"logout":      {"logout.html", map[string]any{"BackURL": ""}},
	"logout-back": {"logout.html", map[string]any{"BackURL": "/"}},

	// These two redirect to "/" by script; they only show a card with scripting disabled.
	"home":     {"home.html", map[string]any{}},
	"webauthn": {"webauthn_verify.html", map[string]any{}},
}

func renderCaseNames() []string {
	names := make([]string, 0, len(renderCases))
	for n := range renderCases {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func loadTemplates() (*template.Template, error) {
	funcs := sprig.FuncMap()
	funcs["extra"] = func(string) string { return "" }
	funcs["issuer"] = func() string { return "NetBird" }
	funcs["logo"] = func() string { return "" }
	funcs["url"] = func(_, assetPath string) string { return "/oauth2/" + assetPath }
	return template.New("").Funcs(funcs).ParseFS(web.FS(), "templates/*.html")
}

// renderHandler serves /render/{name}.
func renderHandler() (http.Handler, error) {
	tmpls, err := loadTemplates()
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := renderCases[r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data := map[string]any{"ReqPath": "/oauth2/auth"}
		for k, v := range c.data {
			data[k] = v
		}
		var buf bytes.Buffer
		if err := tmpls.ExecuteTemplate(&buf, c.tmpl, data); err != nil {
			http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(buf.Bytes())
	}), nil
}

// sampleQR returns a QR-sized placeholder image (not a scannable code).
func sampleQR() string {
	const cells, scale = 25, 8
	img := image.NewGray(image.Rect(0, 0, cells*scale, cells*scale))
	seed := uint32(0x9e3779b9)
	for cy := 0; cy < cells; cy++ {
		for cx := 0; cx < cells; cx++ {
			seed = seed*1664525 + 1013904223
			c := color.Gray{Y: 255}
			if seed>>31 == 1 {
				c.Y = 0
			}
			for y := 0; y < scale; y++ {
				for x := 0; x < scale; x++ {
					img.SetGray(cx*scale+x, cy*scale+y, c)
				}
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
