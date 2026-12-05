# Changelog

All notable changes to Cutsheet are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Performance

- Cache each device's latest snapshot commit and pack loose Git objects every
  500 snapshot commits. In a 50-device, 10,000-commit benchmark, steady-state
  unchanged polls fell from a median of 12.1 seconds to about 0.13 milliseconds.

### Security

- Redact recognized device credentials in HTML and Markdown reports and in
  analysis JSON, including new SQLite records, using stable fingerprints so
  rotations remain visible. Git configuration snapshots retain the raw
  configuration for recovery.
- Updated the Go toolchain to 1.26.11 and its dependencies, scheduled vulnerability checks, ran tests under the race detector, and hardened the container runtime.
- Sandbox change report previews so their scripts cannot access the app's
  local storage. Serve the web UI with browser security headers and update
  frontend dependencies to resolve audit findings. `report.html` opened
  directly from the API is sandboxed by its own Content-Security-Policy.
- Restrict tokenless first-run API access to direct loopback requests with a local Host and an allowed Origin.
- Refuse `Via`, `X-Forwarded-Proto`, and malformed Host ports in first-run mode.
  The Vite dev proxy marks requests from non-loopback clients as forwarded.
- Require `application/json` for device create and update bodies, cap those bodies at 1 MiB, reject trailing data after the JSON value, and set HTTP server timeouts and a header size limit.
- Require credentials to be re-entered when a device PATCH changes its collector type, connection target, or SSH command.
- Require a configured root for file device writes through the API and confine file collection to that root when enabled.
- Reject collector reads and configs larger than 32 MiB.
- Create new data directories and SQLite databases with owner-only permissions.
  Existing installs keep their current modes. Run `chmod 700` on the data
  directory and `chmod 600` on `cutsheet.db*` to match.
- The device edit form now sends back stored collector settings it has no
  field for, such as `unifi_os`, instead of dropping them.

### Added

- Syslog-triggered snapshots attribute config changes to device usernames when
  the UDP message is a recognized audit event (Cisco-family CONFIG_I / NX-OS
  VSHD_SYSLOG_CONFIG_I, Junos UI_COMMIT). The username is stored on the change
  as `changed_by`, shown in the timeline and change detail, and included in
  webhook/Discord notifications. Missing or unrecognized audit bodies still
  trigger snapshots with empty attribution.
- `pkg/configdiff` analysis engine (bootstrapped from config-diff-explainer):
  deterministic, offline config diff analysis with risk findings, rollback
  and validation plans, operator checklist, stakeholder brief, and HTML
  report, behind a stable JSON schema (`diff-analysis-v1`).
- Parser paths for Cisco IOS/IOS XE, Ubiquiti EdgeSwitch, EdgeOS/VyOS,
  Palo Alto PAN-OS, Juniper Junos, Fortinet FortiOS, UniFi controller JSON
  exports, eero collector JSON snapshots, and a generic fallback.
- Eero-specific risk findings for removed mesh nodes and removed DHCP
  reservations that still have a retained port forward targeting the former
  reserved IP.
- `cutsheet-cli explain`, the offline diff CLI for one-off change review.
- Server platform: device registry, git-backed snapshot store, polling
  scheduler, and the analysis pipeline from snapshot changes to recorded
  findings (SQLite).
- Read-only collectors: `file` (fixtures and demo), `ssh` (vendor presets,
  host key verification), `unifi` (UniFi Network controller API), and
  `eero` (unofficial eero cloud API with out-of-band session token).
- Credential encryption at rest (NaCl secretbox) for passwords, private
  keys, and session tokens.
- REST API with bearer token auth (`cutsheet token create`) and on-demand
  snapshots.
- UDP syslog trigger for on-demand snapshots, with `--syslog-listen`,
  `--syslog-debounce`, `--syslog-cooldown`, `CUTSHEET_SYSLOG_LISTEN`,
  `CUTSHEET_SYSLOG_DEBOUNCE`, and `CUTSHEET_SYSLOG_COOLDOWN`.
- Severity-filtered webhook and Discord notifications.
- React web UI (timeline, devices, change detail, settings), embedded into
  the server binary via go:embed with SPA fallback.
- Zero-hardware demo mode seeding sample devices and analyzed changes.
- Docker image and compose deployment with healthcheck and non-root user.
- Version injection: `make build`, `make docker-build`, and the compose
  build report `git describe` (or `$VERSION`) via `/healthz`.
- cutsheet.dev landing page.
- BGP/OSPF neighbors as first-class `touched_routing_peers` facts with
  add/remove/remote-AS change findings (analysis schema v1.2).

### Documentation

- README screenshots of the change detail, device list, timeline, and full
  report tab, captured from `cutsheet demo` data.
- README rewritten to the adoption standard: differentiator on the first
  screen, a keyword-rich "What it does" section, a real risk-finding output
  block, "Why not Oxidized, RANCID, or NetBox?" and "What Cutsheet is not"
  sections, and a prominent cutsheet.dev link.
- Added maintainer-health files: `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, GitHub issue templates (bug, feature, and a blank-issue
  config with contact links), and a pull request template.
