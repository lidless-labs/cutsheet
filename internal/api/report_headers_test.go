package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestReportHTMLIsSandboxedWhenOpenedDirectly covers a report opened as a
// top-level document (bookmark, pasted link) instead of through the UI's
// sandboxed iframe. The CSP sandbox gives it an opaque origin so its script
// cannot reach the UI's localStorage token, while the report's own inline
// script and styles keep working.
func TestReportHTMLIsSandboxedWhenOpenedDirectly(t *testing.T) {
	h, st := newTestServer(t, nil)
	id, _ := seedReportChange(t, st)

	rec := do(t, h, "GET", fmt.Sprintf("/api/v1/changes/%d/reports/report.html", id), "")
	wantStatus(t, rec, http.StatusOK)
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"sandbox allow-scripts",
		"default-src 'none'",
		"script-src 'unsafe-inline'",
		"style-src 'unsafe-inline'",
		"form-action 'none'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, directive) {
			t.Errorf("report.html Content-Security-Policy = %q, missing %q", csp, directive)
		}
	}
	if strings.Contains(csp, "allow-same-origin") {
		t.Errorf("report.html sandbox must not allow same origin: %q", csp)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("report.html Referrer-Policy = %q, want no-referrer", got)
	}

	// Inert formats do not execute, so they keep the plain nosniff treatment.
	rec = do(t, h, "GET", fmt.Sprintf("/api/v1/changes/%d/reports/report.md", id), "")
	wantStatus(t, rec, http.StatusOK)
	if csp := rec.Header().Get("Content-Security-Policy"); csp != "" {
		t.Errorf("report.md unexpectedly carries a CSP: %q", csp)
	}
}
