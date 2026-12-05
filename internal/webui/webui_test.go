package webui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lidless-labs/cutsheet/web"
)

func TestHandlerServesIndex(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(rec.Body.String(), `<div id="root">`) {
		t.Errorf("GET / body does not look like the SPA shell")
	}
}

func TestHandlerClientRouteFallback(t *testing.T) {
	for _, path := range []string{"/devices", "/settings", "/changes/42"} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200 (index fallback)", path, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), `<div id="root">`) {
			t.Errorf("GET %s did not serve the SPA shell", path)
		}
	}
}

func TestHandlerMissingAssetIs404(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/nope.js", nil))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /assets/nope.js status = %d, want 404", rec.Code)
	}
}

func TestHandlerSecurityHeaders(t *testing.T) {
	assets, err := fs.Glob(web.Dist, "dist/assets/*.js")
	if err != nil || len(assets) == 0 {
		t.Fatalf("find embedded JavaScript assets: %v (found %d)", err, len(assets))
	}
	cases := []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/", http.StatusOK},
		{http.MethodGet, "/changes/1", http.StatusOK},
		{http.MethodGet, strings.TrimPrefix(assets[0], "dist"), http.StatusOK},
		{http.MethodGet, "/assets/nope.js", http.StatusNotFound},
		{http.MethodPost, "/", http.StatusMethodNotAllowed},
	}
	headers := map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	handler := Handler()
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			res := rec.Result()
			defer res.Body.Close()
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.status)
			}
			for name, want := range headers {
				if got := res.Header.Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			csp := res.Header.Get("Content-Security-Policy")
			// script-src 'unsafe-inline' and frame-src blob: are load-bearing:
			// the blob report preview inherits this policy and runs an inline
			// script. Dropping either breaks the preview with no other signal.
			for _, directive := range []string{
				"frame-ancestors 'none'", "connect-src 'self'", "object-src 'none'",
				"script-src 'self' 'unsafe-inline'", "style-src 'self' 'unsafe-inline'", "frame-src blob:",
			} {
				if !strings.Contains(csp, directive) {
					t.Errorf("Content-Security-Policy = %q, missing %q", csp, directive)
				}
			}
		})
	}
}

func TestEmbeddedReportIframeIsSandboxed(t *testing.T) {
	assets, err := fs.Glob(web.Dist, "dist/assets/*.js")
	if err != nil {
		t.Fatalf("find embedded JavaScript assets: %v", err)
	}
	// Scan every chunk: a lazily loaded chunk must not grant same-origin
	// either, even when the main bundle already carries the sandbox.
	sandboxed := false
	for _, path := range assets {
		data, err := fs.ReadFile(web.Dist, path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(data), "allow-same-origin") {
			t.Errorf("%s grants allow-same-origin; the report frame must stay opaque", path)
		}
		if strings.Contains(string(data), `sandbox:"allow-scripts"`) {
			sandboxed = true
		}
	}
	if !sandboxed {
		t.Fatal(`embedded JavaScript lacks sandbox:"allow-scripts"`)
	}
}

func TestHandlerServesStaticAssetWithContentType(t *testing.T) {
	// Find a real built asset inside the embedded dist so the test does not
	// depend on hashed file names.
	var jsAsset, cssAsset string
	err := fs.WalkDir(web.Dist, "dist/assets", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case strings.HasSuffix(path, ".js") && jsAsset == "":
			jsAsset = strings.TrimPrefix(path, "dist")
		case strings.HasSuffix(path, ".css") && cssAsset == "":
			cssAsset = strings.TrimPrefix(path, "dist")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded dist: %v", err)
	}
	if jsAsset == "" || cssAsset == "" {
		t.Fatalf("embedded dist has no js/css assets (js=%q css=%q)", jsAsset, cssAsset)
	}

	cases := []struct {
		path   string
		wantCT string
	}{
		{jsAsset, "text/javascript"},
		{cssAsset, "text/css"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", tc.path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantCT) {
			t.Errorf("GET %s Content-Type = %q, want prefix %q", tc.path, ct, tc.wantCT)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("GET %s returned an empty body", tc.path)
		}
	}
}

func TestRootDoesNotShadowAPI(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(`{"api":true}`))
	})
	root := Root(api)

	for _, path := range []string{"/api/v1/devices", "/api/v1/changes/1/reports/report.html", "/healthz"} {
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code != http.StatusTeapot {
			t.Errorf("GET %s status = %d, want %d (API handler)", path, rec.Code, http.StatusTeapot)
		}
		if !strings.Contains(rec.Body.String(), `"api":true`) {
			t.Errorf("GET %s was not handled by the API handler", path)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "" {
			t.Errorf("GET %s received the SPA Content-Security-Policy: %q", path, csp)
		}
	}
}

func TestRootServesSPAForNonAPIPaths(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("API handler should not see %s", r.URL.Path)
	})
	root := Root(api)

	for _, path := range []string{"/", "/devices", "/changes/7"} {
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `<div id="root">`) {
			t.Errorf("GET %s did not serve the SPA shell", path)
		}
	}
}
