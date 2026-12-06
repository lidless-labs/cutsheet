# Cutsheet

## What it does

Cutsheet records network device configurations in Git and flags risky changes, such as a trunk that starts carrying every VLAN or a firewall rule that starts allowing traffic from any source. The self-hosted server includes a web UI for managing devices, triggering snapshots, and reviewing findings and rollback plans. The standalone diff CLI compares two config files offline.

This guide follows `main`. The latest release, `v0.1.0`, already has the eero collector. Since that release, `main` has added the eero device form, eero-specific parsing and risk rules, and syslog-triggered snapshots with attribution for recognized audit messages. The MIT relicense and Go 1.26 toolchain upgrade also landed after that release.

![Change detail for a Core Switch snapshot flagged HIGH: 11 findings, starting with an access port changed to a trunk and BPDU protection removed, each with config evidence and a recommendation](docs/screenshots/finding.png)

## Install and run

Clone the source to build either the native binaries or the Compose image.

```sh
git clone --branch main https://github.com/lidless-labs/cutsheet.git
cd cutsheet
```

### Go build

`go.mod` requires Go 1.26.0 and specifies the Go 1.26.11 toolchain. The server embeds the checked-in web assets, so building the binaries takes Go and Make. [Go module](go.mod) · [Build targets](Makefile)

```sh
make build
./cutsheet serve --data-dir ./data
```

Open the web UI on loopback port 8633. To explore with bundled configs, run `make demo` and start the server with `--data-dir ./demo-data`. Demo seeding requires an empty or missing data directory.

### Docker Compose

```sh
docker compose up -d --build
docker compose exec cutsheet cutsheet token create --data-dir /data --name web-ui
```

Compose builds the server and UI from source, publishes port 8633 on host loopback, and keeps `/data` in the `cutsheet-data` volume. The container sees browser requests as coming from outside its loopback interface, so use the token from the second command in **Settings**. [Compose configuration](docker-compose.yml)

## Configure

Use **Devices** in the UI, the REST API, or `cutsheet device add` to register a device. The CLI also supports `device list` and `device rm`. Set a poll interval in seconds (300 by default for `device add`) or use 0 for manual snapshots when syslog triggers are disabled.

| Collector | Configuration |
| --- | --- |
| `file` | Reads a local config file from `path`. |
| `ssh` | Fetches command output using `host`, `username`, a pinned `host_key`, and a password or private key. Presets are available for Cisco IOS, EdgeOS, VyOS, Junos, and FortiOS. For a custom command, use a read-only command that returns config text. |
| `unifi` | Reads network, port, firewall, routing, and Wi-Fi settings from a UniFi Network controller. Supply the controller URL and credentials, and choose a site if needed. |
| `eero` | Reads network settings, nodes, profiles, forwards, and reservations through the unofficial eero cloud API. Supply an existing `session_token` and specify `network_id` if the account has multiple networks. Replace the token when it expires. |

Register a bundled config file without connecting to a device.

```sh
./cutsheet device add --data-dir ./data --id sample-switch --collector file \
  --config '{"path":"./testdata/catalyst-before.cfg"}' --interval 0
```

In **Devices**, select **Snapshot now** to capture it. **Timeline** shows changes by device and severity and opens the report for an analyzed change.

- To allow creating file devices or changing their paths through the API, set `cutsheet serve --file-collector-root DIR` or `CUTSHEET_FILE_COLLECTOR_ROOT`. While set, file collectors resolve relative paths from that directory and accept only existing regular files whose resolved paths stay inside it. File devices created or retargeted through the API store the resolved absolute path. Devices added with the CLI keep the path as typed. With no root, use the local CLI to register file devices.
- To trigger snapshots from UDP syslog, set `--syslog-listen` or `CUTSHEET_SYSLOG_LISTEN` to an address and port on the Cutsheet host. The listener matches an enabled device by SSH `host` or collector `syslog_source`. It coalesces repeated messages for 10 seconds by default and ignores new messages for that device for 30 seconds after a snapshot finishes. Set `--syslog-debounce` or `--syslog-cooldown` to change those windows.
- For change alerts, set `--webhook-url` for JSON POSTs, `--discord-webhook-url` for Discord, or both. `--notify-min-severity` sets the alert threshold (default `low`). The corresponding environment variables are `CUTSHEET_WEBHOOK_URL`, `CUTSHEET_DISCORD_WEBHOOK_URL`, and `CUTSHEET_NOTIFY_MIN_SEVERITY`.

![Devices page listing four demo devices with their vendor (parser mode), collector, poll interval, last change severity, and Snapshot now, Edit, Disable and Delete actions](docs/screenshots/devices.png)

![Timeline of demo config changes, newest first, with HIGH severity badges and finding counts per change](docs/screenshots/timeline.png)

### Offline diff CLI

```sh
./cutsheet-cli explain --before before.cfg --after after.cfg --out ./reports/change-001
./cutsheet-cli preflight --current running.cfg --candidate proposed.cfg
```

`explain` writes JSON, Markdown, and HTML reports with findings, rollback and validation plans, and an operator checklist. `preflight` prints candidate findings and rollback confidence to stdout. Add `--json` to emit the analysis as JSON. Either command accepts `--vendor` to override automatic parser selection.

The web UI shows the same HTML report under **Full report** on each change.

![Full report tab showing severity totals, rollback risk, risk findings, and side-by-side before and after config blocks](docs/screenshots/change-report.png)

## How it works

A change after the first snapshot follows this path.

```mermaid
flowchart TD
    Trigger["Scheduled poll, manual snapshot, or matched syslog"] --> Fetch["Collector fetches config"]
    Fetch --> Snapshot["Git stores new snapshot content"]
    Snapshot --> Parse["Parse and diff against the processed baseline"]
    Parse --> Rules["Risk rules assign findings and severity"]
    Rules --> Record["Write reports and record change in SQLite"]
    Record --> UI["Timeline and reports via REST API"]
    Record --> Alert["Configured webhooks at or above the severity threshold"]
```

The first snapshot establishes a baseline. Cutsheet compares later fetches byte for byte with the latest snapshot and commits only new content. The analyzer diffs parsed blocks and objects, then applies deterministic rules to changes such as VLAN scope, routing peers, and firewall access. The change severity is the highest finding severity, or `none` if there are no findings. The data directory holds `snapshots/` for the Git repo, `cutsheet.db` for devices and changes, and `reports/` for report bundles.

| Config input | Parser mode |
| --- | --- |
| Cisco IOS or IOS XE | `cisco-ios` |
| Ubiquiti EdgeSwitch | `edgeswitch` |
| EdgeOS or VyOS | `edgeos` or `vyos` |
| Palo Alto PAN-OS set commands | `panos` |
| Juniper Junos set and delete commands | `junos` |
| Fortinet FortiOS | `fortios` |
| UniFi Network export | `unifi-json` |
| eero collector snapshot | `eero-json` |
| Other text configs | `generic` |

See [the parser reference](docs/parsers.md) for extraction coverage, risk rules, and limitations.

## Safety

Use device accounts restricted to read-only access and pin the SSH host key for each device. Cutsheet encrypts collector passwords, SSH private keys, and eero session tokens before saving device records. Set `CUTSHEET_SECRET_KEY` to provide a 32-byte key encoded as 64 hex characters. Otherwise Cutsheet generates an owner-only `secret.key` in the data directory. Treat snapshots and reports as sensitive because device configs can contain secrets.

The native server binds to loopback by default. While zero tokens exist, protected API routes accept tokenless requests only from loopback with a `localhost` or loopback-IP Host. Proxy headers and cross-site browser requests are refused. Create a bearer token with `cutsheet token create --data-dir ./data --name web-ui` and enter it in **Settings**. The server stores token hashes, and the CLI provides `token list` and `token rm` for managing them. See [SECURITY.md](SECURITY.md) for the full first-run checks and vulnerability reporting.

### Running behind a reverse proxy / TLS

Cutsheet serves plain HTTP. If you set `--listen` to a non-loopback address,
clients that connect directly send bearer tokens in cleartext. Run Cutsheet
behind a TLS-terminating reverse proxy, and keep the backend listener on
loopback when the proxy runs on the same host. Before making the proxy
reachable, create a token with
`cutsheet token create --data-dir ./data --name web-ui` using the server's data
directory. First-run mode refuses requests with proxy headers.

## Why not Oxidized, RANCID, rConfig, or Batfish?

| Tool | Config backup & Git history | Semantic diff & change risk scoring | Pushes config? | Deployment |
| --- | --- | --- | --- | --- |
| **Cutsheet** | Yes (Git-backed snapshots) | Yes (strips runtime noise, scores ACL/BGP/VLAN risk, plain-English reports) | Never (read-only) | Single Go binary or Docker |
| Oxidized | Yes | Raw text diff only | Never | Ruby daemon |
| RANCID | Yes | Raw unified diff emails | Never | Legacy Perl/Expect |
| rConfig | Yes | Web diff + compliance checks | Optional | PHP/MySQL stack |
| Batfish | No collector | Deep formal reachability modeling | Never | JVM analysis service |

Keep Batfish for formal pre-change reachability modeling. Pick Cutsheet when you want an Oxidized replacement that ships as one Go binary, filters out noisy timestamp/counter churn, and tells you why a switch or firewall change is risky before it wakes you up at 2am.

## FAQ

**Can Cutsheet ever push configuration changes to a switch or firewall?**
No. Cutsheet is read-only by design and only collects running configurations for snapshotting, diffing, and risk analysis.

**Does Cutsheet replace Oxidized or work alongside it?**
It can replace Oxidized directly for scheduled SSH config collection and Git history, adding structured change intelligence and a web UI in one binary.

**Does Cutsheet require an external database?**
No. It uses embedded SQLite plus a local Git repository for config history.

## Part of Lidless Labs

`cutsheet` is maintained by [Lidless Labs](https://lidless.dev) ([GitHub](https://github.com/lidless-labs), [cutsheet.dev](https://cutsheet.dev)). Related NetOps and homelab tools:

- [watchtower](https://github.com/lidless-labs/watchtower) - self-hosted NOC dashboard for LibreNMS and Proxmox VE
- [librenmsctrl](https://github.com/lidless-labs/librenmsctrl) - LibreNMS devices, ports, and alerts over CLI and MCP
- [proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) - Proxmox VE MCP server and CLI with gated writes
- [adguardctrl](https://github.com/lidless-labs/adguardctrl) - AdGuard Home DNS CLI and MCP server with confirm-gated writes

## Development

Run the repository verifier with Go 1.26.11 and Node 22. It checks Go formatting, runs vet, builds the Go packages, runs their tests under the race detector (which needs a C compiler), and runs the web unit tests. [CI workflow](.github/workflows/ci.yml)

```sh
./scripts/verify
```

Use `make ui` to regenerate `web/dist` after editing `web/src`, then rebuild the server. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [LICENSE](LICENSE) for the MIT terms.
