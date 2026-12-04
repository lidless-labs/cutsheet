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
		{name: "Forwarded", host: localHost, headers: http.Header{"Forwarded": {"for=192.0.2.7"}}, wantHint: "proxied access requires an API token"},
		{name: "cross-site origin", host: localHost, headers: http.Header{"Origin": {"https://evil.example"}}, wantHint: "Origin"},
		{name: "same host different port", host: localHost, headers: http.Header{"Origin": {"http://localhost:8080"}}, wantHint: "Origin"},
		{name: "null origin", host: localHost, headers: http.Header{"Origin": {"null"}}, wantHint: "Origin"},
		{name: "empty origin", host: localHost, headers: http.Header{"Origin": {""}}, wantHint: "Origin"},
		{name: "multiple origins", host: localHost, headers: http.Header{"Origin": {"http://localhost:8633", "http://evil.example"}}, wantHint: "Origin"},
		{name: "same-origin IPv4", host: "127.0.0.1:8633", headers: http.Header{"Origin": {"http://127.0.0.1:8633"}}},
		{name: "same-origin localhost", host: localHost, headers: http.Header{"Origin": {"http://localhost:8633"}}},
		{name: "configured origin", host: localHost, headers: http.Header{"Origin": {corsOrigin}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setRequest := func(r *http.Request) {
				r.Host = tc.host
				r.Header = tc.headers.Clone()
			}
			for _, path := range []string{"/healthz", "/api/v1/healthz"} {
				wantStatus(t, do(t, h, http.MethodGet, path, "", setRequest), http.StatusOK)
			}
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
