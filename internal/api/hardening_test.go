package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestFirstRunRequestChecks(t *testing.T) {
	const localHost = "localhost:8633"
	const corsOrigin = "http://localhost:5173"
	h, _ := newTestServer(t, func(c *Config) { c.CORSOrigin = corsOrigin })
	bearerHandler, st := newTestServer(t, nil)
	_, token, err := st.CreateToken(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		host     string
		headers  http.Header
		wantHint string
	}{
		{name: "IPv4", host: "127.0.0.1:8633"},
		{name: "localhost", host: localHost},
		{name: "uppercase localhost", host: "LOCALHOST"},
		{name: "IPv6", host: "[::1]:8633"},
		{name: "IPv6 without port", host: "[::1]"},
		{name: "untrusted host", host: "evil.example:8633", wantHint: "localhost Host"},
		{name: "missing host", wantHint: "localhost Host"},
		{name: "forwarded for", host: localHost, headers: http.Header{"X-Forwarded-For": {"192.0.2.7"}}, wantHint: "proxied access requires an API token"},
		{name: "forwarded host", host: localHost, headers: http.Header{"X-Forwarded-Host": {"evil.example"}}, wantHint: "proxied access requires an API token"},
		{name: "real IP even when empty", host: localHost, headers: http.Header{"X-Real-Ip": {""}}, wantHint: "proxied access requires an API token"},
		{name: "Via", host: localHost, headers: http.Header{"Via": {"1.1 proxy.example"}}, wantHint: "proxied access requires an API token"},
		{name: "forwarded proto", host: localHost, headers: http.Header{"X-Forwarded-Proto": {"https"}}, wantHint: "proxied access requires an API token"},
		{name: "Forwarded", host: localHost, headers: http.Header{"Forwarded": {"for=192.0.2.7"}}, wantHint: "proxied access requires an API token"},
		{name: "cross-site origin", host: localHost, headers: http.Header{"Origin": {"https://evil.example"}}, wantHint: "Origin"},
		{name: "same host different port", host: localHost, headers: http.Header{"Origin": {"http://localhost:8080"}}, wantHint: "Origin"},
		{name: "null origin", host: localHost, headers: http.Header{"Origin": {"null"}}, wantHint: "Origin"},
		{name: "empty origin", host: localHost, headers: http.Header{"Origin": {""}}, wantHint: "Origin"},
		{name: "multiple origins", host: localHost, headers: http.Header{"Origin": {"http://localhost:8633", "http://evil.example"}}, wantHint: "Origin"},
		{name: "same-origin IPv4", host: "127.0.0.1:8633", headers: http.Header{"Origin": {"http://127.0.0.1:8633"}}},
		{name: "same-origin localhost", host: localHost, headers: http.Header{"Origin": {"http://localhost:8633"}}},
		{name: "configured origin", host: localHost, headers: http.Header{"Origin": {corsOrigin}}},
		{name: "IPv4-mapped loopback", host: "[::ffff:127.0.0.1]:8633"},
		{name: "trailing-dot localhost", host: "localhost.:8633", wantHint: "localhost Host"},
		{name: "short IPv4 form", host: "127.1:8633", wantHint: "localhost Host"},
		{name: "hex IPv4 form", host: "0x7f.0.0.1:8633", wantHint: "localhost Host"},
		{name: "extra port segment", host: "127.0.0.1:8633:extra", wantHint: "localhost Host"},
		{name: "non-numeric port", host: "127.0.0.1:evil.example", wantHint: "localhost Host"},
		{name: "localhost-prefixed name", host: "localhost.evil.example:8633", wantHint: "localhost Host"},
		{name: "localhost empty port", host: "localhost:", wantHint: "localhost Host"},
		{name: "IPv4 empty port", host: "127.0.0.1:", wantHint: "localhost Host"},
		{name: "IPv6 empty port", host: "[::1]:", wantHint: "localhost Host"},
		{name: "leading zero port", host: "localhost:0080", wantHint: "localhost Host"},
		{name: "plus sign port", host: "localhost:+80", wantHint: "localhost Host"},
		{name: "minimum port", host: "localhost:1"},
		{name: "maximum port", host: "localhost:65535"},
		{name: "port zero", host: "localhost:0", wantHint: "localhost Host"},
		{name: "port out of range", host: "localhost:65536", wantHint: "localhost Host"},
		{name: "cross-site fetch metadata", host: localHost, headers: http.Header{"Sec-Fetch-Site": {"cross-site"}}, wantHint: "cross-site"},
		{name: "same-origin fetch metadata", host: localHost, headers: http.Header{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"http://localhost:8633"}}},
		// npm run dev: the Vite proxy keeps the browser's Host (changeOrigin
		// false), so Origin and Host both name the dev server.
		{name: "vite dev proxy", host: "localhost:5173", headers: http.Header{"Origin": {"http://localhost:5173"}, "Sec-Fetch-Site": {"same-origin"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setRequest := func(r *http.Request) {
				r.Host = tc.host
				if tc.headers != nil {
					r.Header = tc.headers.Clone()
				}
			}
			for _, path := range []string{"/healthz", "/api/v1/healthz"} {
				wantStatus(t, do(t, h, http.MethodGet, path, "", setRequest), http.StatusOK)
			}
			// A valid bearer token bypasses first-run request checks.
			wantStatus(t, do(t, bearerHandler, http.MethodGet, "/api/v1/devices", "", setRequest, withBearer(token)), http.StatusOK)
			rec := do(t, h, http.MethodGet, "/api/v1/devices", "", setRequest)
			if tc.wantHint == "" {
				wantStatus(t, rec, http.StatusOK)
				return
			}
			wantErrorCode(t, rec, http.StatusUnauthorized, "unauthorized")
			message := decode[errorBody](t, rec).Error.Message
			if !strings.Contains(message, tc.wantHint) {
				t.Errorf("message = %q, want it to contain %q", message, tc.wantHint)
			}
			if tc.wantHint == "localhost Host" && !strings.Contains(message, "cutsheet token create") {
				t.Errorf("message = %q, want token creation guidance", message)
			}
		})
	}
}

func TestBearerAccessBypassesFirstRunChecks(t *testing.T) {
	h, st := newTestServer(t, nil)
	_, token, err := st.CreateToken(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, http.MethodGet, "/api/v1/devices", "", fromAddr("192.0.2.7:1234"), withBearer(token), func(r *http.Request) {
		r.Host = "server.example:8633"
		r.Header.Set("Forwarded", "for=192.0.2.7")
		r.Header.Set("Origin", "https://client.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	wantStatus(t, rec, http.StatusOK)
}

func TestDeviceRequestBodyChecks(t *testing.T) {
	const limit = 1 << 20
	cases := []struct {
		name          string
		contentType   string
		body          string
		unknownLength bool
		wantStatus    int
		wantCode      string
	}{
		{name: "plain text", contentType: "text/plain", body: fileDeviceBody, wantStatus: 415, wantCode: "unsupported_media_type"},
		{name: "missing content type", body: fileDeviceBody, wantStatus: 415, wantCode: "unsupported_media_type"},
		{name: "empty body", wantStatus: 400, wantCode: "bad_request"},
		{name: "JSON with charset", contentType: "application/json; charset=utf-8", body: fileDeviceBody, wantStatus: 201},
		{name: "exact limit", contentType: "application/json", body: fileDeviceBody + strings.Repeat(" ", limit-len(fileDeviceBody)), wantStatus: 201},
		{name: "oversized JSON", contentType: "application/json", body: fmt.Sprintf(`{"id":"gw1","name":"%s"}`, strings.Repeat("x", limit)), wantStatus: 413, wantCode: "payload_too_large"},
		{name: "trailing JSON value", contentType: "application/json", body: fileDeviceBody + `{"id":"gw2"}`, wantStatus: 400, wantCode: "bad_request"},
		{name: "trailing garbage", contentType: "application/json", body: fileDeviceBody + " trailing", wantStatus: 400, wantCode: "bad_request"},
		{name: "oversized trailing whitespace without content length", contentType: "application/json", body: fileDeviceBody + strings.Repeat(" ", limit), unknownLength: true, wantStatus: 413, wantCode: "payload_too_large"},
	}
	for _, authenticated := range []bool{false, true} {
		t.Run(fmt.Sprintf("authenticated=%t", authenticated), func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					h, st := newTestServer(t, nil)
					var token string
					if authenticated {
						var err error
						_, token, err = st.CreateToken(context.Background(), "test")
						if err != nil {
							t.Fatal(err)
						}
					}
					rec := do(t, h, http.MethodPost, "/api/v1/devices", tc.body, func(r *http.Request) {
						r.Header.Del("Content-Type")
						if tc.contentType != "" {
							r.Header.Set("Content-Type", tc.contentType)
						}
						if tc.unknownLength {
							r.ContentLength = -1
						}
						if authenticated {
							withBearer(token)(r)
						}
					})
					if tc.wantCode == "" {
						wantStatus(t, rec, tc.wantStatus)
					} else {
						wantErrorCode(t, rec, tc.wantStatus, tc.wantCode)
						devices, err := st.ListDevices(context.Background())
						if err != nil || len(devices) != 0 {
							t.Fatalf("rejected request changed devices: %v, error: %v", devices, err)
						}
					}
				})
			}
		})
	}
}

func TestDevicePatchBodyChecks(t *testing.T) {
	h, _ := newTestServer(t, nil)
	rec := do(t, h, http.MethodPost, "/api/v1/devices", fileDeviceBody, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
	})
	wantStatus(t, rec, http.StatusCreated)

	cases := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
		wantCode    string
	}{
		{name: "plain text", contentType: "text/plain", body: `{"name":"x"}`, wantStatus: 415, wantCode: "unsupported_media_type"},
		{name: "oversized", contentType: "application/json", body: fmt.Sprintf(`{"name":"%s"}`, strings.Repeat("x", 1<<20)), wantStatus: 413, wantCode: "payload_too_large"},
		{name: "trailing data", contentType: "application/json", body: `{"name":"x"} {"name":"y"}`, wantStatus: 400, wantCode: "bad_request"},
		{name: "valid", contentType: "application/json", body: `{"name":"renamed"}`, wantStatus: 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, h, http.MethodPatch, "/api/v1/devices/gw1", tc.body, func(r *http.Request) {
				r.Header.Set("Content-Type", tc.contentType)
			})
			if tc.wantCode == "" {
				wantStatus(t, rec, tc.wantStatus)
				return
			}
			wantErrorCode(t, rec, tc.wantStatus, tc.wantCode)
		})
	}
}
