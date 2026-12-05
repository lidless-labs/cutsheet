package collector

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPCollectorReadsRejectOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// A complete valid envelope followed by whitespace still counts
		// against the read limit.
		_, _ = io.WriteString(w, `{"data":[]}`)
		padding := strings.Repeat(" ", 1<<20)
		for range 32 {
			if _, err := io.WriteString(w, padding); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	t.Run("UniFi", func(t *testing.T) {
		session := unifiSession{baseURL: server.URL, client: server.Client()}
		if _, err := session.get(context.Background(), "/"); err == nil || !strings.Contains(err.Error(), "32 MiB") {
			t.Fatalf("oversized response error = %v", err)
		}
	})
	t.Run("eero", func(t *testing.T) {
		session := eeroSession{baseURL: server.URL, client: server.Client()}
		if _, err := session.get(context.Background(), "networks"); err == nil || !strings.Contains(err.Error(), "32 MiB") {
			t.Fatalf("oversized response error = %v", err)
		}
	})
}
