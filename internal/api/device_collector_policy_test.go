package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidless-labs/cutsheet/internal/secrets"
	"github.com/lidless-labs/cutsheet/internal/store"
)

func TestDevicePatchCredentialPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, host, password string
		status               int
	}{
		{"new host requires credential", "192.0.2.11", "***", http.StatusBadRequest},
		{"metadata update retains credential", "192.0.2.10", "***", http.StatusOK},
		{"new host accepts new credential", "192.0.2.11", "replacement", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			box := secrets.New([32]byte{})
			h, st := newTestServer(t, func(c *Config) { c.Secrets = box })
			const config = `"username":"operator","preset":"edgeos","insecure_ignore_host_key":true`
			rec := do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"gateway","collector_type":"ssh","collector_config":{"host":"192.0.2.10","password":"original",`+config+`}}`)
			wantStatus(t, rec, http.StatusCreated)
			before, err := st.GetDevice(ctx, "gateway")
			if err != nil {
				t.Fatal(err)
			}
			patch := fmt.Sprintf(`{"name":"Renamed","poll_interval_seconds":120,"collector_config":{"host":%q,"password":%q,%s}}`, tc.host, tc.password, config)
			rec = do(t, h, http.MethodPatch, "/api/v1/devices/gateway", patch)
			after, err := st.GetDevice(ctx, "gateway")
			if err != nil {
				t.Fatal(err)
			}
			if tc.status == http.StatusBadRequest {
				if after != before {
					t.Error("rejected PATCH changed stored device")
				}
				wantErrorCode(t, rec, tc.status, "bad_request")
				if !strings.Contains(rec.Body.String(), "re-enter") {
					t.Fatal("missing credential re-entry instruction")
				}
				return
			}
			wantStatus(t, rec, tc.status)
			if after.Name != "Renamed" || after.PollIntervalSeconds != 120 {
				t.Fatal("metadata update was not stored")
			}
			var saved struct{ Host, Password string }
			if err := json.Unmarshal([]byte(after.CollectorConfig), &saved); err != nil {
				t.Fatal(err)
			}
			wantPassword := "original"
			if tc.password != "***" {
				wantPassword = tc.password
			}
			plaintext, err := box.Decrypt(saved.Password)
			if err != nil || string(plaintext) != wantPassword || saved.Host != tc.host {
				t.Fatal("PATCH did not store the expected target and credential")
			}
		})
	}
}

func TestAPIRejectsFileDeviceWritesWithoutRoot(t *testing.T) {
	st := newTestStore(t)
	h := New(Config{Store: st, Logger: discardLogger()})
	t.Run("create", func(t *testing.T) {
		wantErrorCode(t, do(t, h, http.MethodPost, "/api/v1/devices", fileDeviceBody), http.StatusBadRequest, "bad_request")
	})
	if err := st.CreateDevice(context.Background(), store.Device{
		ID: "existing", Name: "Original", Vendor: "auto", CollectorType: "file",
		CollectorConfig: `{"path":"gw1.cfg"}`,
	}); err != nil {
		t.Fatal(err)
	}
	t.Run("update config", func(t *testing.T) {
		wantErrorCode(t, do(t, h, http.MethodPatch, "/api/v1/devices/existing", `{"collector_config":{"path":"gw2.cfg"}}`), http.StatusBadRequest, "bad_request")
	})
	// Devices seeded by the CLI or demo keep their path, so metadata edits
	// such as renaming or disabling stay available without a root.
	t.Run("update metadata", func(t *testing.T) {
		wantStatus(t, do(t, h, http.MethodPatch, "/api/v1/devices/existing", `{"name":"Renamed","enabled":false}`), http.StatusOK)
	})
	// The web UI's edit form always sends collector_type and collector_config.
	t.Run("update metadata with unchanged config", func(t *testing.T) {
		body := `{"name":"Renamed again","collector_type":"file","collector_config":{"path":"gw1.cfg"},"poll_interval_seconds":900}`
		wantStatus(t, do(t, h, http.MethodPatch, "/api/v1/devices/existing", body), http.StatusOK)
	})
}

func TestDevicePatchSSHCommandRequiresCredential(t *testing.T) {
	box := secrets.New([32]byte{})
	h, _ := newTestServer(t, func(c *Config) { c.Secrets = box })
	const target = `"host":"192.0.2.10","username":"operator","insecure_ignore_host_key":true`
	rec := do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"gateway","collector_type":"ssh","collector_config":{`+target+`,"password":"original","command":"show running-config"}}`)
	wantStatus(t, rec, http.StatusCreated)
	rec = do(t, h, http.MethodPatch, "/api/v1/devices/gateway", `{"collector_config":{`+target+`,"password":"***","command":"show tech-support"}}`)
	wantErrorCode(t, rec, http.StatusBadRequest, "bad_request")
	rec = do(t, h, http.MethodPatch, "/api/v1/devices/gateway", `{"collector_config":{`+target+`,"password":"***","command":"show running-config"}}`)
	wantStatus(t, rec, http.StatusOK)
}

func TestAPIFileCollectorRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "configs")
	sibling := filepath.Join(parent, "configs-other")
	for _, dir := range []string{root, sibling} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config"), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(sibling, "config")
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	h, _ := newTestServer(t, func(c *Config) { c.FileCollectorRoot = root })
	rec := do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"file","collector_config":{"path":"config"}}`)
	wantStatus(t, rec, http.StatusCreated)
	for i, path := range []string{outside, link} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			t.Run("create", func(t *testing.T) {
				create := fmt.Sprintf(`{"id":"outside-%d","collector_config":{"path":%q}}`, i, path)
				wantErrorCode(t, do(t, h, http.MethodPost, "/api/v1/devices", create), http.StatusBadRequest, "bad_request")
			})
			t.Run("update", func(t *testing.T) {
				patch := fmt.Sprintf(`{"collector_config":{"path":%q}}`, path)
				wantErrorCode(t, do(t, h, http.MethodPatch, "/api/v1/devices/file", patch), http.StatusBadRequest, "bad_request")
			})
		})
	}
}

func TestDevicePatchCredentialPolicyOtherCollectors(t *testing.T) {
	for _, tc := range []struct {
		name, collector, create, patch string
	}{
		{"unifi new url", "unifi",
			`{"url":"https://controller.example","username":"viewer","password":"original"}`,
			`{"url":"https://other.example","username":"viewer","password":"***"}`},
		{"unifi insecure tls", "unifi",
			`{"url":"https://controller.example","username":"viewer","password":"original"}`,
			`{"url":"https://controller.example","username":"viewer","password":"***","insecure_tls":true}`},
		{"eero new base url", "eero",
			`{"session_token":"original","network_id":"net-1","base_url":"https://api.example.invalid"}`,
			`{"session_token":"***","network_id":"net-1","base_url":"https://other.example.invalid"}`},
		{"retype with sentinel", "ssh",
			`{"host":"192.0.2.10","username":"operator","password":"original","preset":"edgeos","insecure_ignore_host_key":true}`,
			`{"collector_type":"unifi","collector_config":{"url":"https://192.0.2.10","username":"operator","password":"***"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newTestServer(t, func(c *Config) { c.Secrets = secrets.New([32]byte{}) })
			rec := do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"dev","collector_type":"`+tc.collector+`","collector_config":`+tc.create+`}`)
			wantStatus(t, rec, http.StatusCreated)
			patch := tc.patch
			if !strings.HasPrefix(patch, `{"collector_type"`) {
				patch = `{"collector_config":` + patch + `}`
			}
			wantErrorCode(t, do(t, h, http.MethodPatch, "/api/v1/devices/dev", patch), http.StatusBadRequest, "bad_request")
		})
	}
}

func TestDevicePatchTypeChangeRequiresConfig(t *testing.T) {
	h, _ := newTestServer(t, func(c *Config) { c.Secrets = secrets.New([32]byte{}) })
	rec := do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"dev","collector_type":"ssh","collector_config":{"host":"192.0.2.10","username":"operator","password":"original","preset":"edgeos","insecure_ignore_host_key":true}}`)
	wantStatus(t, rec, http.StatusCreated)
	wantErrorCode(t, do(t, h, http.MethodPatch, "/api/v1/devices/dev", `{"collector_type":"unifi"}`), http.StatusBadRequest, "bad_request")
}

func TestAPIFileCollectorRootErrorsAreUniform(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "configs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	present := filepath.Join(parent, "present.cfg")
	if err := os.WriteFile(present, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := newTestServer(t, func(c *Config) { c.FileCollectorRoot = root })
	var messages []string
	for i, path := range []string{present, filepath.Join(parent, "missing.cfg"), "../present.cfg", "missing.cfg"} {
		rec := do(t, h, http.MethodPost, "/api/v1/devices", fmt.Sprintf(`{"id":"f%d","collector_config":{"path":%q}}`, i, path))
		wantErrorCode(t, rec, http.StatusBadRequest, "bad_request")
		messages = append(messages, rec.Body.String())
		if strings.Contains(rec.Body.String(), parent) || strings.Contains(rec.Body.String(), "lstat") {
			t.Errorf("error for %q reveals filesystem detail: %s", path, rec.Body.String())
		}
	}
	for _, m := range messages[1:] {
		if m != messages[0] {
			t.Errorf("errors differ, so they reveal which paths exist:\n%s\n%s", messages[0], m)
		}
	}
}

func TestAPIFileCollectorStoresAbsolutePath(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "router.cfg"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, st := newTestServer(t, func(c *Config) { c.FileCollectorRoot = root })
	wantStatus(t, do(t, h, http.MethodPost, "/api/v1/devices", `{"id":"f","collector_config":{"path":"router.cfg"}}`), http.StatusCreated)
	d, err := st.GetDevice(context.Background(), "f")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Path string }
	if err := json.Unmarshal([]byte(d.CollectorConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Path != filepath.Join(resolved, "router.cfg") {
		t.Fatalf("stored path = %q, want absolute path inside the root", cfg.Path)
	}
}
