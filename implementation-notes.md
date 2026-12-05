# Implementation Notes

Running log of decisions, deviations, and tradeoffs not captured in the spec
(`docs/superpowers/specs/2026-06-09-cutsheet-design.md`). Newest entries at the bottom.

## 2026-06-09 - Bootstrap

- **Fresh history instead of imported history.** The spec allowed importing
  config-diff-explainer's git history. Chose to vendor the working tree at a single
  initial commit instead: the source repo's history contains tracked
  `.claude/memory-handoffs/` files, and scrubbing history before a future public
  release (filter-repo) has been painful on past projects. Cutsheet history is clean
  from commit zero. Provenance is recorded in the initial commit message.
- **Carried uncommitted WIP from the source repo.** config-diff-explainer had
  finished-looking uncommitted work on `feat/multi-vendor-expansion` (interactive
  HTML report sections, search/filter, escaping test). It builds and tests green, so
  it came along. The source repo was left untouched.
- **Layout:** `internal/configdiff` became `pkg/configdiff` (public library, the
  server will import it), `cmd/config-diff` became `cmd/cutsheet-cli`. Module path
  `github.com/solomonneas/cutsheet`. 30 tests passing after the move.
- **Fixture IP sanitization.** content-guard blocks all RFC 1918 even in fake
  fixtures. All `10.x` fixture/doc/test IPs were remapped into 198.18.0.0/15
  (RFC 2544 benchmark range) with a subnet-preserving mapping:
  `10.0.B.C -> 198.18.B.C`; other `10.A.B.C` prefixes got distinct `198.19.Y.C`
  third octets (10.10.0->198.19.10, 10.10.10->198.19.110, 10.20.0->198.19.20,
  10.20.20->198.19.120, 10.30.0->198.19.30, 10.50.0->198.19.50,
  10.255.0->198.19.255, 10.1.1->198.19.1, 10.9.0->198.19.9). Tests pass unchanged
  in behavior because the mapping is injective per /24.
- **`.claude/` is fully gitignored** in this repo (no tracked handoffs), unlike the
  source repo. Handoffs still get written to `.claude/memory-handoffs/` on disk for
  the local memory ingester; they just never enter git.
- **content-guard pre-push hook** installed from `~/repos/content-guard/hooks/pre-push`.
- **Dogfood constraint:** no enterprise lab hardware available (Cisco Catalyst /
  Palo Alto access ended). Collector order: UniFi API first, EdgeOS/VyOS second,
  Cisco IOS via containerlab/fixtures.
- **Name:** Trunkline was the first pick; burned (live MCP-infra product at
  trunkline.dev). Cutsheet cleared on GitHub/npm/PyPI/cutsheet.dev/.io as of
  2026-06-09. Domain registration is Solomon's action item.

## 2026-06-09 - Device registry, snapshot store, scheduler, server skeleton

- **SQLite instead of Postgres for v1.** The design spec says Postgres, but v1
  optimizes for adoption: a single binary with `modernc.org/sqlite` (pure Go,
  no cgo) means `cutsheet serve --data-dir ./data` works with zero external
  services. All persistence is behind the `internal/store` API, so swapping in
  Postgres for multi-tenant in v1.x is an implementation change, not an API
  change. Embedded SQL migrations (go:embed + schema_migrations table) keep the
  upgrade path honest from day one.
- **Single SQLite connection** (`SetMaxOpenConns(1)`) plus WAL and
  busy_timeout: modernc's driver returns SQLITE_BUSY under pooled concurrent
  writers; one connection sidesteps it at v1's write volume.
- **Snapshot store compares against HEAD, not the worktree.** Save() reads the
  previous content from the HEAD commit tree, so a dirty or hand-edited
  worktree file can't suppress (or fabricate) change detection. PrevCommitHash
  comes from `git log -- <file>` semantics (go-git LogOptions.FileName), so
  devices never see each other's commits. Save() is mutex-serialized: one repo,
  many device goroutines.
- **Collector factory is a registration map.** v1 ships only "file"
  (fixture-driven tests + zero-hardware demo mode); ssh/unifi slot in as new
  map entries in a later unit. Collector config is validated at `device add`
  time, not first poll.
- **Scheduler is deliberately dumb:** one ticker goroutine per enabled device
  with interval > 0, reconciled by Refresh() (stop removed/changed, start
  new). No cron parsing. Poll errors log and continue; a failed collector
  build logs and leaves the device unpolled until the next Refresh. 60s fetch
  timeout default. Tests inject sub-second intervals via Options.Interval
  instead of sleeping on real-time PollIntervalSeconds.
- **Change handler is a callback** (`func(ctx, device, SaveResult)`); the
  serve command just logs for now. The analysis pipeline (configdiff Explain +
  RecordChange + reports) plugs into that seam next.
- **go.mod jumped to go 1.25.0** because current go-git/modernc releases
  require it; toolchain auto-download handles the local 1.22 install.

## 2026-06-09 - Analysis pipeline (snapshot change -> recorded findings)

- **Temp-file bridge to Explain().** `configdiff.Explain` is path-based and
  must stay untouched (stable public API), so `internal/pipeline` writes
  `SaveResult.PrevContent` and the current content to a throwaway
  `os.MkdirTemp` dir and removes it after the call. The report dir is the
  product artifact and is kept.
- **Report dir naming:** `<reportsRoot>/<deviceID>/<UTC YYYYMMDD-HHMMSS>-<8-char
  commit hash>`. Timestamp sorts naturally, the short hash disambiguates and
  ties the bundle back to the snapshot commit. The serve command roots reports
  at `<data-dir>/reports`.
- **Severity ladder** none < low < medium < high lives in the pipeline (rank
  map), not configdiff: configdiff emits per-finding severities, the rollup is
  a storage/UX concern. Unknown severity strings rank as none, so a future
  configdiff severity can't crash the rollup (it would just rank low until the
  map learns it).
- **Summary line format:** `"3 findings (1 high) - 5 blocks changed"`, where
  the parenthetical counts findings at the max severity tier. Zero-finding
  changes record `"no findings - N blocks changed"`.
- **First snapshots get a change row too** (summary "initial snapshot",
  severity none, `{}` analysis, no report dir): the timeline shows when
  monitoring began, and the scheduler's Changed=true on first save means the
  handler fires anyway.
- **Handler reloads content via snaps.GetAt(commit)** rather than widening the
  scheduler's ChangeHandler signature with a content param; keeps the seam
  stable and reads exactly the committed bytes.
- **HandleChange returns the recorded Change** (with the new row id) so the
  upcoming REST/notifier layers can use it without a re-query.

## 2026-06-09 - UniFi + SSH collectors, credentials encrypted at rest

- **Secrets format and key resolution.** `internal/secrets` wraps NaCl
  secretbox; values are self-describing `enc:v1:<base64 nonce+box>` strings so
  they live inside collector config JSON unchanged. Key resolution:
  `CUTSHEET_SECRET_KEY` env (64 hex chars) wins; otherwise a key is
  auto-generated at `<data-dir>/secret.key` (0600) on first use and loaded
  thereafter. Tradeoff, on purpose: the auto-generated file means anyone with
  the whole data dir has the key, but the boomer-friendly default (no env-var
  ceremony) still protects against partial leaks (db-only backups, SQL access,
  copied registry dumps). Document `CUTSHEET_SECRET_KEY` as the hardening
  knob, not a requirement.
- **Encryption boundary is `device add`, decryption boundary is Fetch.** The
  collector factory takes an optional `*secrets.Box`; `New(type, config, nil)`
  still works for validation because constructors never decrypt. Plaintext
  credentials in config pass through `decryptIfNeeded` untouched, so dev/test
  setups and pre-encryption configs keep working. `collector.EncryptConfig`
  knows each type's sensitive fields (unifi: password; ssh: password +
  private_key) and is a byte-for-byte no-op for types without any, so `file`
  device adds never even generate a secret key.
- **UniFi collector output determinism is the contract.** Controllers do not
  guarantee array order, and any byte flutter would make every poll look like
  a change. Output is one JSON document marshaled from a fixed-order struct
  (top-level keys: networkconf, portconf, port_overrides, firewallrule,
  firewallgroup, routing, wlanconf - exactly the sections the configdiff
  unifi-json parser keys on), object keys sorted by encoding/json's map
  ordering, arrays sorted by `_id` with a compact-JSON fallback for entries
  without one (port_overrides). Golden + shuffled-server tests pin this.
- **UniFi endpoints:** `/api/s/<site>/rest/{networkconf,portconf,firewallrule,
  firewallgroup,routing,wlanconf}` plus `/api/s/<site>/stat/device`, from
  which all devices' `port_overrides` arrays are flattened into the one
  top-level key the parser expects. Empty sections marshal as `[]`, keeping
  the shape stable.
- **UniFi auth auto-detect:** try UniFi OS first (`POST /api/auth/login`,
  API prefix `/proxy/network`), fall back to legacy (`POST /api/login`, no
  prefix). `unifi_os: true|false` pins the style and skips the probe.
  Cookie-jar session; the `X-CSRF-Token` from the OS login response is echoed
  on subsequent requests (some UniFi OS versions require it, harmless
  elsewhere).
- **SSH host-key policy:** verify against the configured `host_key` (openssh
  authorized-key format) via `ssh.FixedHostKey`; skipping verification
  requires the literal `insecure_ignore_host_key: true`. There is no silent
  fallback to InsecureIgnoreHostKey, and config without either is rejected at
  add time.
- **SSH presets** map to the show command whose output the matching configdiff
  parser consumes (edgeos/vyos share the vyatta wrapper command). Explicit
  `command` overrides the preset; the preset still drives the vendor default
  at `device add` (`--vendor` omitted: unifi -> unifi-json, ssh preset ->
  same-named vendor mode). Explicit `--vendor` always wins (flag.Visit
  detection, so `--vendor auto` is respected as an explicit choice).
- **In-process SSH test server gotcha:** after writing output and sending
  `exit-status`, the server must close the channel or the client's stdout
  reader never sees EOF and `session.Output` hangs forever (found as a 600s
  test timeout, not a clever insight).

## 2026-06-09 - Notifications (webhook + Discord, severity-filtered)

- **Severity ladder canonicalized in `store.SeverityRank`.** The rank map was
  born unexported in the pipeline; with the notifier needing the same ladder
  for its min-severity filter, the ordering moved to `internal/store` as an
  exported function (store owns the `none/low/medium/high` vocabulary on
  Change/Finding anyway). Pipeline's `maxSeverity` now delegates to it; the
  unknown-severity-ranks-as-none rule is preserved and documented there.
- **Retry policy: one retry, 2s backoff, 10s per-request timeout.** Both
  notifiers retry once on a 5xx response or transport error and fail fast on
  4xx (a rejected payload won't get better by resending). Backoff is an
  unexported field so tests run in milliseconds; the HTTP client is
  injectable, the default carries the 10s timeout.
- **`Fanout.Notify` returns nothing on purpose.** Delivery failures are
  logged per notifier and swallowed: one dead webhook must not block the
  other sinks or fail the pipeline. The serve handler fires it in the same
  goroutine as `HandleChange` since the timeouts bound the worst-case delay
  to one poll loop, not the process.
- **Min-severity filter semantics:** `none` notifies on everything including
  initial snapshots (their changes record severity "none"); the default
  `low` means any finding-bearing change. Empty MinSeverity also falls back
  to `low` so a zero-valued Fanout is safe.
- **Flag/env precedence:** `--webhook-url`, `--discord-webhook-url`,
  `--notify-min-severity` win over `CUTSHEET_WEBHOOK_URL`,
  `CUTSHEET_DISCORD_WEBHOOK_URL`, `CUTSHEET_NOTIFY_MIN_SEVERITY`; the env var
  only fills in when the flag was omitted (flag.Visit detection, same trick
  as `device add --vendor`). Invalid severities are rejected at startup, not
  at first change.
- **Discord embed gotcha:** Discord rejects embeds with empty field values,
  and initial snapshots have no report bundle, so an empty ReportDir renders
  as `(none)` in the Report dir field.

## 2026-06-09 - REST API (stdlib mux, token auth, on-demand snapshots)

- **stdlib net/http instead of chi/echo.** The design spec says "chi or echo";
  Go 1.22 method patterns on http.ServeMux (`GET /api/v1/devices/{id}`) cover
  every route this API needs with zero new dependencies. The deviation buys a
  leaner go.sum and one less framework idiom for contributors to learn; if the
  UI phase ever needs route groups or per-route middleware stacks, chi can be
  introduced behind the same handler signatures.
- **Auth model: bearer tokens in a new `api_tokens` table** (0002 migration:
  id, name, sha256 token_hash, created_at). Plaintext (`cst_` + 64 hex chars)
  is printed exactly once by `cutsheet token create`; only the hash is stored.
  ValidateToken hashes the candidate and constant-time-compares against every
  stored hash (no hash-indexed lookup), so neither lookup nor compare leaks
  timing. Managed by CLI only (`token create|list|rm`); there are deliberately
  no token CRUD endpoints in v1, so an API-level attacker cannot mint tokens.
- **Zero-token localhost mode, on purpose.** While no tokens exist, requests
  from loopback addresses pass unauthenticated; everything non-loopback gets
  401. Rationale: the boomer-friendly first run (`cutsheet serve` then curl
  from the same box, default listen is loopback-only anyway) must work with
  zero ceremony, but the moment the listener is exposed the operator creates
  a token and the door closes everywhere, localhost included. /healthz is the
  only permanently unauthenticated route.
- **Credential redaction is universal, not per-collector.** Responses parse
  collector_config and replace any top-level `password`/`private_key` string
  with `***` regardless of collector type (defense in depth for future
  types); a config that fails to parse is returned as `{}` rather than risk
  echoing raw bytes. Neither plaintext nor `enc:v1:` ciphertext ever leaves
  the server. PATCH treats `***` as "keep the stored credential" so clients
  can round-trip a GET response without wiping secrets; a new plaintext value
  re-encrypts through the same collector.EncryptConfig path as `device add`.
- **Validation extracted to internal/deviceconfig** (ValidID, Validate,
  ApplyDefaults, SuggestedVendor): one shared rule set for the CLI and the
  API. `cmd/cutsheet` keeps thin flag plumbing and delegates; API create
  mirrors `device add` defaults (name=id, vendor suggested-or-auto, collector
  file, interval 300, enabled).
- **SnapshotNow is an injected callback** (`func(ctx, deviceID)
  (*store.Change, bool, error)`) built in cmd/cutsheet, which owns the
  collector/snapshot/pipeline wiring. The analyze+record+notify step is one
  shared closure (makeProcessChange) used verbatim by both the scheduler tick
  handler and SnapshotNow, so the two paths cannot diverge. The fetch+save
  prelude intentionally parallels scheduler.poll rather than sharing it: the
  scheduler caches one collector per device loop and reports through a
  fire-and-forget handler, while snapshot-now builds a fresh collector from
  the current registry row and must return the recorded change.
- **Device mutations refresh the scheduler** via the DevicesChanged hook
  (serve wires it to sched.Refresh), so an API-created device starts polling
  without a restart.
- **Report serving is allowlist-first:** `{name}` must match
  `^[A-Za-z0-9][A-Za-z0-9._-]*\.(md|html|json)$` with `..`, separators, and
  non-basename forms rejected before any filesystem touch, and the joined
  path is re-checked to stay inside the change's report_dir. Content-Type is
  text/html for `report.html` only; .json is application/json, everything
  else text/plain + nosniff, so a crafted file in a report dir cannot become
  stored XSS.
- **min_severity filtering happens in SQL** (store.ListChangesOptions
  .MinSeverity expands the ladder into an IN list) so it composes correctly
  with limit/offset; filtering after pagination would under-fill pages.
  Changes list default limit 50, hard cap 500.
- **serve flags:** `--listen` (env CUTSHEET_LISTEN, default 127.0.0.1:8633,
  loopback by default on purpose) and `--cors-origin` (env
  CUTSHEET_CORS_ORIGIN) for the future UI dev server; preflights are answered
  before auth because they never carry Authorization. Graceful shutdown:
  http.Server.Shutdown with a 5s budget inside the existing signal path,
  then scheduler stop.

## 2026-06-09 - Web UI (Vite + React + TS, embedded via go:embed)

- **Dependencies: react, react-dom, react-router-dom, nothing else.** No UI
  kit, no fetch library, no state manager; one hand-rolled stylesheet
  (`web/src/styles.css`) with CSS variables. Severity colors match the
  notifier exactly (high #E74C3C, medium #E67E22, low #F1C40F, none gray).
  Dev gate is `tsc --noEmit` inside `npm run build` instead of adding vitest:
  the UI logic is thin enough that the type checker plus the Go-side serving
  tests cover the seams, and it keeps node_modules small.
- **`web/dist` is committed to git.** `go build ./cmd/cutsheet` and
  `go install` must work without Node (single-binary adoption story, same
  reasoning as SQLite-over-Postgres), and go:embed needs the files present at
  compile time. No build tag guard; the dist is just always there. Rebuild
  with `make ui` (npm ci + vite build) after touching `web/src`, then rebuild
  the server.
- **Embed lives in `web/embed.go` (package web), serving logic in
  `internal/webui`.** go:embed cannot reference files outside the package
  directory, so `internal/webui` cannot embed `../../web/dist` directly. The
  `web` package is a two-line embed.FS holder; webui owns the SPA rules and
  is the tested surface.
- **Routing: `webui.Root(api)` wraps the API handler with a tiny mux** -
  `/api/` and `/healthz` go to the API (auth, CORS, logging untouched),
  everything else to the SPA handler. Static files serve from the embedded
  FS; extensionless paths fall back to index.html (client routes survive
  refresh); pathy-looking asset names that do not exist 404 instead of
  returning HTML. The SPA itself is unauthenticated by design: it is a
  static shell with no data in it, and every API call it makes goes through
  bearer auth.
- **Report iframe uses a blob URL, not a direct src.** `<iframe src>` cannot
  carry an Authorization header, so once tokens exist a direct iframe at
  `/api/v1/changes/{id}/reports/report.html` would 401. The UI fetches the
  HTML with the bearer header and renders it from a Blob object URL; other
  report files download the same way.
- **Finding evidence comes from the analysis document.** The findings table
  rows (and findings JSON) deliberately do not carry evidence/details; the
  change detail page merges `analysis.risk_findings` into the stored finding
  rows by finding id to render evidence lines in monospace.
- **Auth state probe = GET /devices.** "Open access" (zero-token localhost
  mode) is detected as: request succeeds with no token stored. 401 renders a
  paste-a-token banner; Settings stores the token in localStorage and the
  fetch wrapper attaches it as a Bearer header.
- **Timeline findings count parses the summary line** ("13 findings (4 high)
  - 12 blocks changed") because the list endpoint intentionally omits
  findings; a count regex beats widening the list payload.
- **Smoke-tested end to end:** built binary in a temp dir, seeded file
  devices from the sample fixtures via the API, verified SPA shell at `/`,
  index fallback at `/devices` and `/changes/{id}`, JSON `/healthz`,
  hashed-asset content types, and headless-Chrome renders of all four views
  including a 13-finding high-severity change detail.

## 2026-06-09 - Release prep (demo mode, Docker, README)

- **Demo fixtures are embedded copies, not testdata reads.** `cutsheet demo`
  must work from any install location (Docker image, `go install` binary), so
  `internal/demo/fixtures/` holds copies of the four before/after testdata
  pairs (catalyst, edgeos, unifi, fortinet) behind a go:embed. go:embed cannot
  reach `../../testdata` across package boundaries, and reading the repo
  checkout at runtime would break installed binaries. Cost: ~8 small files
  duplicated; they only change when the testdata pairs do, and the demo test
  pins severity "high" per device so drift surfaces immediately.
- **Demo inventory:** core-switch (cisco-ios), branch-gateway (edgeos),
  campus-unifi (unifi-json), dmz-firewall (fortinet); all four pairs verified
  to produce high-severity findings (11/10/4/6). Seeding goes through the real
  file collector + snapshot store + pipeline, not a shortcut, so the data dir
  is indistinguishable from a real one and stays pollable (configs live at
  `<data-dir>/demo-configs/`). Refuses non-empty data dirs.
- **Dockerfile: alpine runtime, not distroless.** The compose healthcheck
  needs an in-container HTTP probe (busybox wget) and the token-bootstrap flow
  is friendlier with a shell for `docker compose exec`; the static binary
  makes the base choice cosmetic (~8 MB delta). Non-root user, /data volume
  pre-created with matching ownership.
- **ENTRYPOINT/CMD split instead of the spec'd full-serve ENTRYPOINT.** With
  serve args baked into ENTRYPOINT, `docker compose run cutsheet demo ...`
  would append the demo args to the serve command line. ENTRYPOINT
  ["cutsheet"] + CMD ["serve", ...] keeps `up` behavior identical while
  making one-shot subcommands (demo seeding, token create on a stopped stack)
  work the standard way.
- **Docker auth caveat documented in README:** published-port requests reach
  the container from the Docker bridge, never loopback, so the zero-token
  localhost allowance cannot apply in compose; the quickstart makes
  `docker compose exec cutsheet cutsheet token create` a first-class step.
  Compose publishes on 127.0.0.1 by default. NOT smoke-tested here: no docker
  on this machine; the image build + healthcheck + exec flow need a pass on a
  docker host before release.
- **README rewritten as the adoption surface** (docker-compose quickstart
  first, demo mode, real-device examples on 198.18.x, notifications, security
  model, roadmap teaser). Deep parser content (extraction lists, risk-finding
  list, limitations, architecture) moved to docs/parsers.md; the vendor table
  stayed in the README. The old CLI-centric README content survives between
  the two files.
- **`make build` now builds both binaries** (`cutsheet` from cmd/cutsheet,
  `cutsheet-cli` from cmd/cutsheet-cli). The old target built only the CLI
  under the name "cutsheet", which collided with the server binary the README
  now leads with. Added `make demo` and `make docker-build`.

## 2026-06-09 - Docker smoke test + dogfood correction

- **Docker smoke test PASSED** on an LXC container (Ubuntu 24.04, docker.io 29.1.3,
  compose 2.40): image builds from the multi-stage Dockerfile, compose comes up
  healthy, docker-bridge requests correctly hit the zero-token 401 (confirming
  the README caveat), `docker compose exec cutsheet cutsheet token create
  --data-dir /data --name x` works exactly as documented, authed API + embedded
  UI serve, and tokens survive `compose restart` (named volume persistence).
  One compose note: the file intentionally has both `image:` and `build:` keys;
  use `docker compose up -d --no-build` when supplying a pre-built tag.
- **Dogfood plan corrected:** there is no UniFi controller or EdgeOS gateway
  available (earlier docs assumed one; the real home network is eero mesh with
  no managed switch). Primary live testbed is now containerlab VyOS/FRR via the
  existing SSH collector. A future "eero" collector against the unofficial eero
  cloud API is the real-gear path; it should emit a stable-sorted JSON snapshot
  (generic parser first, dedicated eero-json parser later).

## 2026-06-09 - eero cloud collector

- **New "eero" collector** against the unofficial eero cloud API
  (`https://api-user.e2ro.com/2.2`), mirroring the proven behavior of the
  eero-cli project (which wraps fulviofreitas/eero-api) rather than inventing
  endpoints. Auth is a session cookie: every request carries the token as the
  `s` cookie, no Authorization header. Responses use a
  `{"meta":...,"data":...}` envelope.
- **No OTP login, no refresh.** Cutsheet does not implement eero's
  login -> SMS/email code -> verify flow; users obtain a session token out of
  band (eero-cli `eero auth`) and paste it into the collector config. The
  library's refresh endpoint (`POST /2.2/account/refresh`) requires a
  `refresh_token` that the OTP login flow never issues, and sessions are
  long-lived (~30 days) without rotation, so the collector skips refresh
  logic entirely: a 401 surfaces a clear "re-authenticate and update
  session_token" error instead of silently rotating a credential that v1
  could not write back to the device config anyway.
- **Config:** `{"session_token": "..." (encrypted at rest, registered in the
  collector sensitiveFields map), "network_id": optional, "base_url":
  optional test override}`. With no network_id, a sole network is
  auto-selected; a multi-network account errors with a name=id listing
  (stricter than eero-cli's warn-and-use-first, deliberate for a
  non-interactive poller). An explicit network_id is validated against the
  account's networks listing, which itself tolerates the three response
  shapes eero has served (bare array, `{"networks":[...]}`,
  `{"networks":{"count":N,"data":[...]}}`).
- **Snapshot document:** one deterministic JSON doc with alphabetical
  top-level sections - eeros, forwards, network, profiles, reservations -
  from `GET networks/{id}` plus the eeros/forwards/profiles/reservations
  subresources. The eero cloud mixes telemetry into config payloads, so
  network detail, eero nodes, and profiles are whitelist-filtered to config
  fields (drops client lists, speed tests, health, geo_ip, heartbeats,
  status); forwards and reservations are pure config and pass through whole.
  Arrays sort by resource `url` (every eero object carries one), JSON
  fallback. 2-space indent + sorted keys + trailing newline so the generic
  line differ produces readable diffs. Determinism proven by a shuffled fake
  server in tests (golden fixture, UPDATE_GOLDEN=1 refresh).
- **Vendor default is "eero"** (`SuggestedVendor("eero") = "eero"`).
  The eero collector snapshot is now handled by the `eero-json` parser in
  `pkg/configdiff`.
- **Header note from reading the prior art:** the Python lib builds a
  `DEFAULT_HEADERS` dict (User-Agent etc.) but never actually attaches it to
  requests, so the cloud API demonstrably does not gate on User-Agent; the
  collector sends Go's default UA.

## 2026-06-09 - Live testbed: containerlab FRR, first real-device dogfood

- Permanent testbed deployed on an LXC container: containerlab 0.76 topology with two
  FRR 10.2.1 routers (custom image: quay.io/frrouting/frr + openssh, vty group
  membership for the ssh user) with an OSPF adjacency on 198.18.100.0/30.
- Collector setup that works against FRR: collector ssh, custom command
  `vtysh -c 'show running-config'`, vendor cisco-ios. FRR's Cisco-style syntax
  parses well enough for real findings: removing a static route via vtysh
  produced RISK-001 (medium, "Route removed") with the full report bundle one
  poll cycle later. First end-to-end run against a live routing daemon.
- Both lab and server persisted as systemd units; note the lab unit uses
  `containerlab deploy --reconfigure`, so a unit restart resets router runtime
  config to the frr.conf baseline, which cutsheet then records as drift
  (useful: it exercises change detection on every lab restart).
- vtysh warns `Can't open /etc/frr/vtysh.conf` on exec; cosmetic, output is fine.

## 2026-06-10 - Audit fixes from the line-check report

- Bumped golang.org/x/crypto v0.50.0 -> v0.52.0 (5 reachable vulns via the
  SSH collector) and pinned `toolchain go1.25.11` in go.mod (go1.25.0 stdlib
  vulns); added a govulncheck step to CI so the next CVE fails loudly.
- Declared Go 1.25 as the floor everywhere (README badge, AGENTS.md, CI
  go-version); go.mod is the source of truth. The old "1.22+" claim only
  worked through GOTOOLCHAIN auto-downloads.
- Documented the eero collector: README device-add example with the
  out-of-band session-token flow, architecture diagram entry, parsers.md
  note. That original note described generic JSON diffing and was superseded
  by the 2026-07-09 `eero-json` parser entry below.
- New CI `web` job: `npm ci && npm run build` then
  `git diff --exit-code web/dist`, so the committed embedded UI can no
  longer drift from web/src and TypeScript errors fail CI. Also added a
  gofmt gate to the Go job (one unformatted file had already slipped in).
- Wired version injection: `make build` and `make docker-build` pass
  `git describe --tags --always` via `-X main.version`. The Docker context
  excludes .git, so the Dockerfile takes a `VERSION` build arg and compose
  forwards `$VERSION` (default `dev`). Plain `docker compose up --build`
  therefore still reports `dev` unless VERSION is exported; acceptable until
  release builds go through make. Seeded CHANGELOG.md (Keep a Changelog)
  with an Unreleased section covering everything shipped so far.
- The README screenshot TODO (INFO finding) was left as is, not in scope.
  (Earlier note claimed the Devices page lacked an eero collector form.
  That is stale. Devices.tsx ships file/ssh/unifi/eero.)

## 2026-07-09 - Syslog-triggered snapshots

- Added `internal/syslogtrigger` as a stdlib-only UDP listener that matches
  packet sender IPs to enabled devices, then calls the same `makeSnapshotNow`
  path as the REST API. Originally the packet body was ignored and used only
  as a hint to re-read the full config; issue 22 later added optional
  username extraction from recognized audit events (see 2026-08-09 note).
- Matching sources come from top-level `collector_config.syslog_source` for
  any collector and from SSH `collector_config.host` for SSH devices. The
  existing collector config validation already ignores unknown JSON fields, so
  `syslog_source` is inert for fetch paths and needed no collector changes.
- The source map is rebuilt lazily with a 30 second TTL. Literal IPs avoid DNS;
  hostnames resolve through `net.DefaultResolver` in normal operation, while
  tests use literal `127.0.0.1` sources against real UDP sockets.
- Triggering is per-device debounced with a fixed window: the first packet
  arms the timer and later packets coalesce without resetting it. A sliding
  window was rejected because a device that logs more often than the
  debounce interval would never fire, and chatty devices are the interesting
  ones. A second debounced fire is skipped
  while a snapshot for that device is still in flight. Unknown sources are
  dropped with rate-limited debug logs so noisy networks do not spam logs.
  After a snapshot callback returns, the listener starts a per-device
  cooldown (default 30 seconds) and drops matching packets during that window
  instead of deferring them into another debounce timer. Cooldown drops use
  rate-limited debug logs with suppressed counts.
- `cutsheet serve` now accepts `--syslog-listen` / `CUTSHEET_SYSLOG_LISTEN`
  and `--syslog-debounce` / `CUTSHEET_SYSLOG_DEBOUNCE`; flags win over env.
  It also accepts `--syslog-cooldown` / `CUTSHEET_SYSLOG_COOLDOWN`.
  Empty listen address keeps the feature disabled.

## 2026-07-09 - eero configdiff parser

- Added `pkg/configdiff/eero.go` for the deterministic eero collector JSON
  shape: `eeros`, `forwards`, `network`, `profiles`, and `reservations`.
  Auto-detection requires those top-level sections plus `/2.2/networks/` or
  `/2.2/eeros/` URL signatures, and it runs after UniFi detection so UniFi
  exports containing a stray `forwards` key still parse as UniFi.
- Mapping is deliberately narrow. `forwards[]` entries become NAT blocks with
  eero port-forward evidence; they do not become ACL/firewall rules because
  eero exposes destination port, target IP, protocol, and enabled state, but
  not source scope or full firewall policy. This avoids false ACL broadening
  and avoids treating a forwarded internal `443` or `22` service as router
  management exposure.
- `network.dns` maps to observability, WiFi name/password/WPA3/guest settings
  map to management, eero nodes map to interface-like inventory blocks, and
  profiles/reservations remain block changes only. Unsupported requested rule
  families - default route, VLAN, switching, VPN, AAA, and full ACL policy -
  are not represented in the eero snapshot.
- The parser originally redacted evidence fields ending in `.password`.
  The 2026-12-05 output-boundary credential redaction entry below supersedes
  that behavior.

## 2026-07-09 - eero risk rules

- Added two eero-only analyzer rules without changing `Explain()`, exported
  types, or the diff-analysis schema. Removed eero mesh inventory blocks now
  emit a medium availability finding because client coverage and backhaul
  redundancy can change even when no CLI-style interface shutdown line exists.
- Removed eero reservations are correlated against the normalized after-state
  NAT blocks. If a retained eero port forward still targets the removed
  reservation IP, the analyzer emits a high NAT finding. This uses the
  `after.Blocks` already available inside `analyze`, so unchanged forwards can
  be considered without widening the public API.
- The regression fixture is `testdata/eero-reservation-forward-*.json`, using
  only 198.18.0.0/15 addresses. The existing eero node golden was updated for
  the new availability title, and the reservation-forward golden pins the high
  retained-forward title.

## 2026-08-08 - Public secret and report-path redaction

- API credential redaction now uses the collector package's sensitive-field
  registry, with the existing `password`/`private_key` fallback kept as defense
  in depth. This keeps eero `session_token` encryption, create/get/list
  redaction, and redacted PATCH merge behavior on the same source of truth.
- Webhook JSON keeps the existing `report_dir` field for compatibility, but
  the value is now the stable public reference `change-<id>` instead of
  `store.Change.ReportDir`'s server-local filesystem path. Discord embeds no
  longer include report paths or report-directory basenames; they show the
  numeric Change ID field instead.

## 2026-08-08 - Documentation drift (issue 25)

- Trivial documentation edit. GraphTrail skipped.
- README: removed stray `</content>` / `</invoke>` markers after the License
  section, dropped shipped syslog-triggered snapshots from the Roadmap
  (feature is documented under Syslog-triggered snapshots), and documented
  `cutsheet-cli preflight` next to `explain`.
- `docs/parsers.md`: purity contract corrected to `AnalyzeContent()` (pure
  in-memory). `Explain()` reads configs and writes the report bundle.
- Corrected the 2026-07-07 note that claimed Devices.tsx lacked an eero form.
  The page already offers collector type `eero` with session token and
  network ID fields.

## 2026-08-08 - Go module identity (issue 19)

- Migrated the module path from `github.com/solomonneas/cutsheet` to
  `github.com/lidless-labs/cutsheet` before first release so `go install` and
  downstream imports match the canonical GitHub org. This is an identity
  rename only: `pkg/configdiff` stays in place as shared product lineage.
- Every internal Go import was rewritten to the new path. Clone/security docs
  that advertised the old repo URL were updated to match; historical notes
  that record the original bootstrap path were left alone.
- Regression guard lives in `internal/modidentity`: it asserts `go.mod`
  declares the canonical module and that no `.go` file imports the legacy
  prefix. CI runs that package explicitly; `./scripts/verify` covers it via
  `go test ./...`. The legacy path constant is assembled from parts so a
  bulk rewrite cannot neutralize the guard.

## 2026-08-08 - Undefined-but-referenced objects (issue 21)

- Added a deterministic cross-check in `pkg/configdiff` that compares
  interface-applied ACL, route-map, and prefix-list references against
  defined objects in the before/after block sets. Findings emit through the
  existing `riskFindings` → `add()` path (high / `undefined_reference`), so
  persistence, API, summaries, notifications, and HTML/markdown reports pick
  them up without new schema fields.
- Cisco forms covered: `ip access-group NAME|NUM in|out`,
  `ip policy route-map NAME`, and `match ip|ipv6 address prefix-list NAME`
  inside a route-map that is applied to an interface. Definitions recognized
  via existing ACL blocks plus new `route-map` / `prefix-list` classifyLine
  kinds. EdgeOS/VyOS equivalent: `set interfaces … firewall in|out|local name`
  checked against `set firewall name` / `ipv6-name` ACL blocks.
- Diff-aware silence rules: no finding when the object is defined, when the
  reference was removed, or when the same dangling key already existed in the
  before state. Names match case-insensitively. Detail/evidence ordering is
  sorted for stable RISK-* IDs.

## 2026-08-09 - Syslog change attribution (issue 22)

- Extended `internal/syslogtrigger` to parse recognized config-change audit
  bodies for a device username while keeping the existing trigger semantics:
  any packet from a known source still schedules a snapshot. Unrecognized
  bodies leave attribution empty (graceful degradation).
- Patterns follow Oxidized's syslog.rb coverage for Cisco-family CONFIG_I
  (IOS / stackwise / IOS XR / EOS / NX-OS) and Junos `UI_COMMIT`. Parsing is
  regex-based rather than token-index based so PRI/timestamp prefixes do not
  shift the username.
- Debounce keeps the latest non-empty username seen in the window so a noise
  packet that arms the timer can still pick up a later audit event.
- Attribution is persisted as `changes.changed_by` (migration 0003), exposed
  on the changes API as `changed_by`, shown in the timeline and change
  detail when non-empty, and included in webhook JSON / Discord embeds
  (Discord omits the field when empty because Discord rejects blank embed
  values). Poll and REST snapshot paths pass an empty string.

## 2026-08-09 - BGP/OSPF peers as first-class objects (issue 23)

- Added additive `touched_routing_peers` facts and bumped the analysis schema
  to `1.2`. Peers are extracted semantically from existing `routing:*` blocks
  (Cisco/FRR multiline `router bgp|ospf`, EdgeOS/VyOS `set protocols bgp|ospf`)
  so block IDs and fingerprints stay stable for concurrent workstreams.
- Core change detection covers neighbor add/remove plus BGP remote-AS (and
  OSPF area when present). Findings reuse category `routing` with specific
  titles (`BGP neighbor added|removed`, `BGP remote-AS changed`,
  `OSPF neighbor added|removed`) at high severity.
- Fixtures: `testdata/bgp-peers-*.cfg`, `testdata/ospf-peers-*.cfg`, plus
  matching golden summaries. Markdown/HTML reports gain a Routing Peers
  section and validation checklist item when peers are touched.

## 2026-08-19 - Golden-state compliance and baseline drift (issue 20)

- **Root cause.** `SnapshotStore.Save` committed observed config to git HEAD
  before `pipeline.HandleChange` finished. Scheduler and on-demand paths only
  call processing when `SaveResult.Changed` is true, and identical content
  returned `Changed=false`, so a transient report/DB failure permanently
  skipped that change on later polls.
- **Recovery design: durable processing cursor, not pending marker / rollback.**
  Each device has an untracked `devices/<id>/.processing-cursor` JSON file
  (`last_processed_commit`) written atomically at mode 0600. The cursor is
  persisted *before* a new git commit so a crash after commit cannot make
  identical HEAD content look processed. `Save` returns `Changed=true` while
  HEAD is ahead of the cursor, with `Prev*` taken from the cursor baseline.
  `MarkProcessed(deviceID, commitHash)` advances the cursor only when
  `commitHash` is the device's current HEAD commit. Rollback was rejected: it
  would drop the observed commit from history and still lose the change on a
  crash between commit and rollback.
- **Supersede semantics.** If A is unprocessed and B arrives, analysis uses
  last-processed P→B (not A→B), so P→A is not dropped from the reported
  timeline. Intermediate A remains in git history.
- **Upgrade / recovery.** Missing cursor + identical HEAD seeds
  `last_processed=HEAD` (safe for pre-feature repos). Corrupt or stale cursors
  are rewritten conservatively behind HEAD so work is retried, never silently
  skipped. Legacy `.pending-processing` sidecars migrate to a cursor whose
  baseline is the pending `prev_commit_hash`, then the sidecar is removed.
- **Promotion point.** Shared `makeProcessChange` (scheduler + snapshot-now)
  and the demo seeder call `MarkProcessed` only after `HandleChange` succeeds.
  Notify remains best-effort and does not hold the cursor back; a recorded
  change must not be re-analyzed forever because a webhook timed out.
  Duplicate change rows remain possible if the process crashes after
  `RecordChange` but before `MarkProcessed` (no unique constraint on commit
  hash yet). Lane E notification/report-path redaction notes are unchanged.
- **Real-path HandleChange failure fixture.** Scheduler and snapshot-now
  regression tests plant `reportsDir` as a regular file so nested
  `MkdirAll(reportsDir/<device>/...)` fails with ENOTDIR (`not a directory`).
  That shape is root-stable; `chmod 0555` on the reports directory is not
  (root can still create children). Assertions require the first attempt to
  surface that pipeline error before the blocker is replaced with a directory
  and the identical retry succeeds. Test-only; GraphTrail impact unchanged
  (`changed_symbols=0`, `edge_churn=0`).

## 2026-08-08 - Report preview blob URL lifecycle (#16)

- **Bug:** `ChangeDetailPage`'s report-preview effect listed `reportUrl` in its
  dependency array. `setReportUrl(url)` re-ran the effect; cleanup called
  `URL.revokeObjectURL` on the URL the iframe had just been given. The early
  return on `reportUrl` stopped a refetch loop but not the revoke.
- **Follow-on race:** the report effect originally depended on
  `[tab, change, toast]` only. On `/changes/:id` transition, the id dispose
  effect could revoke without cancelling the prior fetch; a late success could
  create/adopt a stale blob URL and block the next load.
- **Fix:** `createReportPreviewController` owns async load/cancel plus
  adopt/dispose. Soft cleanup abandons in-flight work without revoking a live
  iframe URL; `dispose()` abandons and revokes (route leave / unmount). Load
  requires `String(changeId) === routeId`. `id` is in the report effect deps.
  Late success/failure from an abandoned fetch cannot adopt or toast.
  `reportUrl` stays out of the effect dependency list.
- **Test:** deferred-promise Node tests exercise the same controller the page
  calls (route transition, overlapping loads, late success/failure,
  StrictMode setup-cleanup-setup, exact revoke counts), plus adopt/dispose
  unit coverage. Runner: `node --experimental-strip-types --test
  "src/**/*.test.ts"` (`npm --prefix web test`). Wired into `./scripts/verify`
  and the CI `web` job so the regression is not orphaned.

- Added the pure, additive `pkg/configdiff.EvaluatePolicy` API. A versioned
  `DesiredStatePolicy` declares required and forbidden VLANs, routes,
  management services, AAA statements, and firewall property text. Existing
  `AnalyzeContent` and `Explain` behavior and schema remain unchanged.
- Each result retains separate `current`, `predecessor`, and
  `selected_baseline` evaluations, plus deterministic current-to-predecessor
  and current-to-selected-baseline comparisons. Each comparison lists
  introduced and resolved findings by category, expectation, normalized
  requirement, and status, independent of evidence ordering. The policy
  version is included at the result, evaluation, comparison, and individual-
  finding levels, so records remain interpretable after a policy is revised.
- Policy facts are extracted from active statements only. A leading Cisco
  `no ` is rejected before management, route, AAA, VLAN, or firewall facts are
  inventoried. Firewall facts are read from parser-selected ACL/firewall
  blocks, including Cisco named ACL bodies. The same guard closes existing
  false-positive paths for management exposure, ACL broadening, trunk-all-VLAN
  detection, and enabled spanning-tree features, while command-level change
  tracking still retains explicit removal commands.
- Policy output has no timestamps or map-backed output fields. Requirements,
  findings, comparisons, and evidence are sorted before marshaling to preserve
  stable JSON bytes for identical inputs. Policy values are normalized before
  deduplication, so casing and whitespace variants produce one finding.

## 2026-08-29 - Scheduler retry test synchronization (#39)

- `TestSchedulerReinvokesHandlerWhileUnprocessed` treated the first unchanged
  call count as permanent. A scheduler tick between that sample and the next
  poll changed the count once, leaving the test unable to recover before its
  deadline.
- The test now waits for a handler acknowledgment sent after `MarkProcessed`,
  then calls `SnapshotStore.Save` with the same content and requires
  `Changed=false`. This checks the processing cursor against HEAD directly.
  Production scheduler behavior is unchanged.

## 2026-09-07 - Set-style removal policy facts (#38)

- Policy fact extraction treats a leading `delete ` command as a removal, matching
  the established `no ` behavior. EdgeOS, Junos, and PAN-OS parsers retain
  set-style delete statements so treating them as enabled facts produced false
  forbidden findings and hid missing required facts.
- The shared removal predicate continues to feed the management, ACL broadening,
  and switching detectors. Regression coverage includes positive set-style
  commands and removal forms for management, route, AAA, firewall, and VLAN
  parser paths.

## 2026-09-07 - Go 1.26 security floor

- Raised the supported Go floor to 1.26.0 and pinned local, CI, and Docker
  builds to Go 1.26.8. `golang.org/x/crypto` v0.56.0 requires this floor and
  remediates reachable SSH collector findings GO-2026-6354 and GO-2026-6355.
- Kept the module update narrow. Only the direct x/crypto requirement changed.
  The existing indirect module selection remained intact.

## 2026-12-04 - Go 1.26.11 and CI hardening (#44)

- Go 1.26.8 left 12 reachable standard-library vulnerabilities in
  `net/http`, `crypto/tls`, `crypto/x509` and `net/textproto`. Local, CI and
  Docker builds now pin Go 1.26.11. `golang.org/x/net` moved to v0.63.0, and
  `go mod tidy` moved `x/crypto` to v0.59.0 and `x/sys` to v0.50.0. This
  supersedes the 1.26.8 pin in the 2026-09-07 entry.
- CI ran only on pushes with `paths-ignore`, so `govulncheck` went months
  without running. A weekly schedule and `workflow_dispatch` now run every
  job. `govulncheck` is pinned to v1.10.0 instead of `@latest`, and the three
  actions are pinned to commit SHAs, so Dependabot proposes each change as a
  reviewable PR.
- `go test -race` runs in CI and in `scripts/verify`, so the local gate still
  predicts CI. The race detector needs cgo and a C compiler.
- The compose service runs with a read-only root, all capabilities dropped,
  `no-new-privileges`, and a tmpfs on `/tmp`. Everything the server writes is
  under `/data` (SQLite and its WAL files, the snapshot repo, reports,
  `secret.key`) or `/tmp` (the analysis scratch directory, SQLite temp files).

## 2026-12-04 - Report preview sandbox and browser security headers (#43)

- The change report preview is a `blob:` iframe created by the SPA. It now has
  `sandbox="allow-scripts"` without `allow-same-origin`, so the report runs in
  an opaque origin and cannot read the API token in the UI's `localStorage`.
- A `blob:` document inherits the CSP of the page that created it. The SPA's
  policy therefore keeps `script-src 'unsafe-inline'`, `style-src
  'unsafe-inline'` and `frame-src blob:`, because `pkg/configdiff` renders the
  report's filter script and stylesheet inline. Removing any of them leaves
  the preview rendering as inert HTML with no error in the UI. Tests in
  `internal/webui` pin these directives. Replacing `'unsafe-inline'` with a
  hash of the report script is the tighter option. It couples `internal/webui`
  to `pkg/configdiff` output and is left for a later change.
- `X-Frame-Options` and `frame-ancestors` do not apply to local-scheme
  documents such as `blob:`, so `DENY` and `'none'` on the SPA do not block
  the preview.
- The security headers wrap only the SPA handler. API responses do not get
  them, which a test asserts.
- `report.html` fetched from the API as a top-level document carries its own
  `Content-Security-Policy: sandbox allow-scripts; default-src 'none'; ...`.
  Without it, opening the report URL directly would run report script in the
  app's origin.

## 2026-12-04 - First-run API access limits (#45)

- First-run mode (zero API tokens) used to trust any loopback connection.
  That allowed DNS rebinding (a hostile page re-resolving its own name to
  127.0.0.1), blind cross-site `text/plain` POSTs, and silent exposure behind
  a same-host reverse proxy.
- In first-run mode the API now also requires a `localhost` or loopback-IP
  Host, no forwarding headers (`X-Forwarded-For`, `X-Forwarded-Host`,
  `X-Forwarded-Proto`, `X-Real-IP`, `Forwarded`, `Via`), and an `Origin`,
  when present, that matches the request Host or the configured
  `--cors-origin`. Token-authenticated requests skip these checks.
- This supersedes the 2026-06-09 description of first-run mode as "loopback
  passes unauthenticated". Both `/healthz` and `/api/v1/healthz` stay open in
  every mode, so a rebound page can still learn that Cutsheet runs and its
  version.
- The Host must be `localhost` or a loopback IP literal with an optional
  port written as decimal digits from 1 to 65535 without leading zeros.
  `localhost.`, `127.1` and `0x7f.0.0.1` are refused. Requests with
  `Sec-Fetch-Site: cross-site` are refused, which covers a cross-site request
  whose browser omits `Origin`.
- The Vite dev proxy (`web/vite.config.ts`) keeps `changeOrigin: false` so the
  proxied Host matches the browser's Origin and `npm run dev` works in
  first-run mode.
- Known limit: a same-host proxy that rewrites Host to `localhost` or a
  loopback address and adds no forwarding headers is indistinguishable from
  a local client. nginx with a bare `proxy_pass http://127.0.0.1:8633;` does
  this. `SECURITY.md` tells operators to create a token before using any
  proxy.
- With `npm run dev -- --host`, the Vite dev proxy sets `X-Forwarded-For`
  from the socket address of any non-loopback client, so first-run mode
  refuses those requests even when Host names localhost. Loopback clients
  can still use first-run mode through Vite.
- Device create and update bodies must be `application/json`, at most 1 MiB,
  and exactly one JSON value. The whole body is read before decoding, so the
  size cap also covers trailing bytes and bodies without a Content-Length.
- HTTP server timeouts: `WriteTimeout` is 180s because snapshot-now runs a
  collector fetch capped at 60s, analysis, and notifications inside the
  request. Each notifier can take about 22s with its single retry.

## 2026-12-05 - Snapshot latest-commit sidecar and packing (#60)

- Each device directory holds an untracked `.latest-commit` file (mode 0600)
  with the commit hash, blob hash and the HEAD it was checked at. A lookup
  trusts it only when it was stamped at the current HEAD (or by this
  process's own Saves) and the blob still matches HEAD. Anything else falls
  back to the `repo.Log` walk and rewrites the file. After a restart each
  device pays one walk.
- Loose objects are packed every 500 commits, at most 5,000 objects per pack
  with go-git's default delta window of 10. Packing runs under the store
  lock, so the cap keeps a store upgraded with a large loose backlog from
  stalling every device at once. When a batch hits the cap, the next pack
  runs 10 commits later until the backlog drains.
- Only one `SnapshotStore` may be open per directory. Packing deletes loose
  objects, and another open handle keeps a cached pack index that does not
  see the new pack. `serve` opens the store once.

## 2026-12-05 - Device credential target and file collector root (#58)

- A device PATCH may send `***` to keep a stored credential only when the
  collector target is unchanged. `collector.SameTarget` compares the parsed
  configs the collector will run with: SSH host, port, username, host key,
  `insecure_ignore_host_key` and the effective command. UniFi and eero
  compare every field except the credential, and file devices compare
  `path`. A collector type change always
  requires the credential again.
- The SSH command counts as part of the target. Otherwise a leaked token could
  keep the stored password and change which command runs on the device.
- `--file-collector-root` gates file devices created or retargeted through the
  API. Those devices store the resolved absolute path, so a later root change
  or a restart without the flag cannot point them somewhere else. Devices added
  with the CLI keep the path as typed, and a metadata-only edit does not
  rewrite it. Every path failure returns one generic error to API callers, so
  they cannot probe which server paths exist. The cause goes to the server log,
  and snapshot errors for a stored path include it.
- File devices seeded by the CLI or `cutsheet demo` keep working without a
  root. A PATCH that leaves the stored path unchanged is allowed, including
  the web UI's edit form, which always sends `collector_config`.
- The edit form sends back stored config keys it has no input for
  (`web/src/deviceConfig.ts`). Dropping `unifi_os` used to switch a UniFi
  device's login style silently, and under the same-target rule it would now
  fail with a credential prompt.
- New data directories are 0700 and new databases 0600. Existing ones keep
  their modes, since tightening them on startup could break a backup user
  that reads the directory.
- `Fetch` opens files through `os.OpenRoot` with `O_NONBLOCK` and checks the
  opened file is a regular file, so a symlink or FIFO swapped in after the path
  check fails closed instead of blocking the poll.

## 2026-12-05 - Output-boundary credential redaction (#59)

- After parsing, analysis, and policy evaluation, redaction processes every
  string in `Analysis` and the policy results. Policy evidence uses the
  detected parser's rules.
- Redaction uses best-effort pattern matching over known credential syntax.
  Every CLI credential pattern that reads a value after a keyword preserves a
  one- or two-digit type or an `encrypted`, `clear`, or `hex` qualifier when
  another value follows it.
- Credential fingerprints use a prefix of an unkeyed SHA-256 hash. Someone
  can match guessable credentials such as the SNMP community `public` by
  hashing candidates.
- Snapshots stay raw. Existing reports and database rows keep their original
  contents.
- Junos brace syntax `community NAME {` is also masked under
  `policy-options`.
- Junos and PAN-OS descriptions beginning with `$9$` and `-AQ==` respectively
  are masked.
- MikroTik values split mid-token by a `\` line wrap and FortiOS multiline PEM
  `private-key` bodies can expose credential material.
- FortiOS `set <attribute> ENC <value>`, quoted Junos `$9$`-style values,
  and PAN-OS tokens beginning with `-AQ==` are redacted by their format.
- UniFi keys without the `x_` prefix rely on the exact-name list.
- Bare `password` or `key` lines inside Cisco banners can be over-redacted.

## 2026-12-05 - Landing page discovery metadata

- The landing page declares one canonical URL. Robots points to the sitemap,
  and the head links to the plain-text project guide.
- FAQ answers appear in the existing page sections and in the JSON-LD graph.
  Social cards reuse the repository banner via a pinned public image URL.
