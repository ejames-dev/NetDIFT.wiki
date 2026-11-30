# NetDIFT

**NetDIFT** is a zero-LLM, pure-Rust network-layer **Dynamic Information Flow Tracking (DIFT)** and **monotonic capability-attenuation gateway** for internal AI agents (coding, SRE/DevOps, triage, and MCP-connected agents). Rather than relying on probabilistic "LLM-as-a-judge" prompt firewalls, NetDIFT sits at the wire boundary across HTTP/1.1, MCP (JSON-RPC 2.0), A2A cross-agent delegation, and RFC 1035 UDP DNS, enforcing a formal 2D epistemic security lattice (`Integrity × Confidentiality`) whose join operator (`⊔`) strictly climbs upward and never lowers session taint. Once a session ingests untrusted external input or confidential internal data, capabilities deterministically attenuate—blocking control-plane writes, privileged/unknown/batched MCP tool calls, Lethal Trifecta HTTP/URL/DNS exfiltration, and multi-agent worm taint laundering—with single-use, replay-guarded, HMAC-SHA256-signed human declassification checkpoints.

**Current release: v0.1.0** (November 28, 2026) — see [Releases](https://github.com/ejames-dev/NetDIFT/releases) and [`CHANGELOG.md`](https://github.com/ejames-dev/NetDIFT/blob/main/CHANGELOG.md). Live showcase and pre-rendered forensic report: **[netdift.evanjames010101.workers.dev](https://netdift.evanjames010101.workers.dev)** ([8-step demo report](https://netdift.evanjames010101.workers.dev/demo-report.html)).

NetDIFT is Layer 3 (Zero-Trust Containment) of a 3-layer defensive AI-security suite alongside [OodaTap](https://github.com/ejames-dev/OodaTap) (passive encrypted detection) and [MirageGate](https://github.com/ejames-dev/MirageGate) (active perimeter deception & attribution).

---

## Highlights

- **Formal 2D epistemic security lattice** — `Integrity (Biba)` (`Trusted ⊏ SemiTrusted ⊏ Untrusted`) × `Confidentiality (Bell-LaPadula)` (`Public ⊏ Internal ⊏ Confidential`) with compile-time monotonic `join` (`⊔`) and intentionally **no** downward/meet/reset method, plus automatic `Lethal Trifecta` (`Untrusted ∧ Confidential`) lockdown.
- **Hardened pure-stdlib HTTP/1.1, MCP & A2A proxy** — zero async runtime (`std::net`), bounded worker pool (`max_connections`), Slowloris deadlines, strict RFC 9112 request & response anti-smuggling, hop-by-hop and method-override header stripping, `--lock-session` sidecar pinning, and anti-SSRF private/loopback/IMDS/IPv4-mapped-IPv6 blocking on external origins.
- **Fail-closed MCP JSON-RPC 2.0 inspector** — parses single calls and batch arrays (up to 256 items, UTF-8 BOM safe), permits only explicit read-only methods/tools when untrusted, fails closed on unknown tools, malformed JSON, conflicting `params.name`/`params.tool`, `Content-Encoding` payloads, and multi-tool batch declassification.
- **RFC 1035 UDP DNS exfiltration & entropy guard** — rejects `QR=1`, `QDCOUNT != 1`, and QNAME compression pointers; catches single-label and split-subdomain Shannon entropy exfiltration (`H >= 3.6`), oversized labels/QNAMEs, subdomain-of-allowlist smuggling, and non-allowlisted Lethal Trifecta DNS egress (`RCODE=5 REFUSED`), running in global high-water `"*"` lattice mode across active HTTP sessions.
- **Bidirectional cross-agent provenance** — domain-separated HMAC-SHA256 `X-NetDIFT-Provenance` headers automatically stamped on outbound `peer_agent` requests (incrementing `hop_count` up to `max_provenance_hops`) and verified/inherited on both inbound requests and peer responses; forged headers fail closed by escalating the session to `Untrusted` and returning `403`.
- **Single-use scoped human declassification** — `X-NetDIFT-Declassify` tokens bound to CSPRNG `jti` nonce, `session_id`, `method`, normalized `target_host`, traversal-hardened `path_prefix`, strict `mcp_tool`, `approver`, `reason`, and TTL; nonces are replay-guarded (`MAX_NONCE_CACHE = 8192`, fail-closed on saturation) and session taint is never reset.
- **SIEM forensics, offline HTML reports & loopback console** — streams Elastic Common Schema (`ECS v8.11.0`) JSONL (`0600` file perms, symlink refusal), renders zero-CDN dark-mode HTML reports with inline SVG charts, and serves a hardened loopback Admin Web Console (`127.0.0.1:8091`) with DNS-rebinding `Host`/`Origin` validation and constant-time admin token auth.
- **Reproducible red-team demo & benchmark** — `netdift demo` runs an 8-step simulation over real loopback TCP/UDP sockets; `netdift bench` validates `0.0%` clean-agent FPR, `100.0%` attack containment recall, `~5.9 µs` mean wire overhead, and `$0.00` LLM judge spend.

## Download & install

Download a static binary archive from the [latest GitHub Release](https://github.com/ejames-dev/NetDIFT/releases/latest) (each archive includes `netdift`, `policies/default_policy.yaml`, `README.md`, `LICENSE`, `CHANGELOG.md`, and `SECURITY.md`) and verify `SHA256SUMS.txt`:

| Platform | Asset (`v0.1.0`) |
| --- | --- |
| Linux x86_64 (static musl) | `netdift-v0.1.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static musl) | `netdift-v0.1.0-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `netdift-v0.1.0-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `netdift-v0.1.0-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 MSVC | `netdift-v0.1.0-x86_64-pc-windows-msvc.zip` |
| Checksums | `SHA256SUMS.txt` |

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf netdift-v0.1.0-x86_64-unknown-linux-musl.tar.gz
./netdift-v0.1.0-x86_64-unknown-linux-musl/netdift demo
```

Or build from source (requires **Rust stable 1.85+**, Edition 2021):

```bash
git clone https://github.com/ejames-dev/NetDIFT.git
cd NetDIFT
cargo build --release
./target/release/netdift demo --keep-alive
```

## How it works

NetDIFT intercepts outbound agent HTTP/MCP/A2A traffic and UDP DNS queries on loopback listeners, evaluates every request against the session's monotonic 2D security lattice, and enforces deterministic capability attenuation before any packet leaves the gateway:

```text
AI Agent (Coding / SRE / Triage / MCP Client)
  │                                            │
  │ HTTP/1.1 · MCP JSON-RPC · A2A              │ RFC 1035 UDP DNS
  ▼                                            ▼
┌─ HTTP/MCP/A2A Proxy (127.0.0.1:8090) ──────┐ ┌─ UDP DNS Guard (127.0.0.1:5353) ─┐
│  RFC 9112 anti-smuggling · Header hygiene  │ │  High-water "*" session lattice  │
│  Session pinning (--lock-session)          │ │  Per-label & split-label H>=3.6  │
│  Inbound X-NetDIFT-Provenance verification │ │  Lethal Trifecta RCODE=5 REFUSED │
└─────────────────────┬──────────────────────┘ └────────────────┬─────────────────┘
                      ▼                                         │
┌─────────────── Deterministic Evaluator & 2D Lattice ──────────┴─────────────────┐
│  L = Integrity (Trusted ⊏ SemiTrusted ⊏ Untrusted)                              │
│      × Confidentiality (Public ⊏ Internal ⊏ Confidential)  [monotonic join ⊔]   │
│  1. MCP Biba Guard (fail-closed)     4. Confidential External Write Guard       │
│  2. Control-Plane Biba Write Guard   5. URL Query/Path Entropy Exfil Guard      │
│  3. Lethal Trifecta Egress Lock      +  Single-Use X-NetDIFT-Declassify Check   │
└─────────────────────┬─────────────────────────────────────────┬─────────────────┘
                      │ Allow / Declassified                    │ Block (403 / REFUSED)
                      ▼                                         ▼
  Anti-SSRF IP Check ──▶ Upstream Forward             ECS v8.11.0 JSONL (0600)
  Outbound Peer X-NetDIFT-Provenance Stamp            Zero-CDN HTML Forensic Report
  Post-Ingress Monotonic Join (L_sess ⊔= L_origin)    Admin Console (127.0.0.1:8091)
```

> **Protocol scope (`v0.1.0`):** The proxy operates as an HTTP/1.1 forward/origin-form proxy. Opaque `CONNECT` tunneling is intentionally disabled (`405 Method Not Allowed`) and `https://` absolute-form proxy requests return `501 Not Implemented`; TLS MITM with enterprise CA pinning is on the roadmap.

See [DIFT lattice and policy engine](https://github.com/ejames-dev/NetDIFT/wiki/DIFT-Lattice-and-Policy-Engine) and [Proxy and DNS enforcement](https://github.com/ejames-dev/NetDIFT/wiki/Proxy-and-DNS-Enforcement) for full protocol and cryptographic details.

### Tech stack

| Layer | Technology |
| --- | --- |
| Core runtime & networking | Rust Edition 2021 (`MSRV 1.85`), pure `std::net` multi-threaded TCP/UDP (**zero async runtime**) |
| Cryptography | RustCrypto `hmac` `0.12`, `sha2` `0.10`, `subtle` `2.6` (constant-time), `rand` `0.8` (`OsRng`), `base64` `0.22`, `hex` `0.4` |
| Policy & serialization | `serde` `1.0`, `serde_json` `1.0`, custom zero-dependency bounded YAML 1.2 / JSON parser (`src/yamlmini.rs`) |
| CLI & time | `clap` `4.5` (`derive`), `chrono` `0.4` |
| Reporting & console | Embedded zero-CDN dark-mode HTML + pure DOM JS, inline SVG, `ECS v8.11.0` JSONL |
| Showcase site | Cloudflare Workers static assets (`site/`, `cf`, strict CSP `_headers`) |

### Data model

Core public Rust types (`src/lib.rs` exports all 11 modules):

- **Lattice & lineage (`src/lattice.rs`):** `Integrity`, `Confidentiality`, `SecurityLabel` (`CLEAN`, `join`, `is_lethal_trifecta`, `posture_badge`), and `ProvenanceEdge`.
- **Wire credentials (`src/provenance.rs`):** `ProvenanceClaim` (`v1.<payload>.<mac>`), `DeclassificationClaim` (`dcl1.<payload>.<mac>`), and `ProvenanceCodec`.
- **Policy (`src/policy.rs`, all `#[serde(deny_unknown_fields)]`):** `PolicyConfig`, `ServerConfig`, `OriginRule`, `OriginRole` (`standard | control_plane | peer_agent | mcp_server | external`), `McpPolicy`, `DnsPolicy`, `EnforcementConfig`, `TelemetryConfig`.
- **Evaluation & store (`src/evaluator.rs`, `src/store.rs`, `src/dns.rs`):** `EvalRequest`, `EvalDecision`, `McpInspection`, `Verdict` (`allow | block | declassified`), `ProtocolKind` (`http | mcp | a2a | dns`), `AgentSession`, `AuditEvent`, `MetricsSummary`, `Snapshot`, `DnsQueryInfo`, `DnsEvalOutcome`.

### API surface

**CLI subcommands** (`src/main.rs`):

| Command | Purpose | Key flags |
| --- | --- | --- |
| `netdift serve` | Run HTTP/MCP/A2A proxy + UDP DNS guard + loopback console | `--policy`, `--proxy-listen`, `--dns-listen`, `--admin-listen`, `--ecs-out`, `--lock-session`, `--allow-non-loopback` |
| `netdift demo` | Run 8-step live red-team simulation over loopback sockets | `--policy`, `--ecs-out`, `--html`, `--keep-alive`, `--admin-listen` |
| `netdift bench` | Run 5-cohort FPR / recall / latency benchmark | `--sessions` (`10`) |
| `netdift declassify` | Mint a single-use scoped `X-NetDIFT-Declassify` token | `--session`, `--method`, `--host`, `--path`, `--mcp-tool`, `--approver`, `--reason`, `--ttl` (`300`), `--secret-file`, `--json` |
| `netdift verify-provenance <HDR>` | Verify & decode an `X-NetDIFT-Provenance` header offline | `--max-hops` (`8`), `--secret-file`, `--json` |

**Loopback Admin Web Console API** (`127.0.0.1:8091`, loopback `Host`/`Origin` validated):

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /` | Loopback | Zero-CDN live dark-mode console UI (polls `/api/snapshot` every `2s`) |
| `GET /api/snapshot` | Loopback | Bounded `Snapshot` JSON (max 200 sessions, 32 edges/session, 200 events) |
| `POST /api/verify-provenance` | Loopback | Verify `{"header": "v1...."}` against HMAC-SHA256 provenance key |
| `POST /api/declassify` | `X-NetDIFT-Admin-Token` / `Bearer` | Mint single-use `X-NetDIFT-Declassify` token (constant-time token auth) |
| `GET /api/report.html` | Loopback | Standalone dark-mode HTML forensic report (`?download=1` for attachment) |
| `GET /api/alerts.ecs.jsonl` | Loopback | `ECS v8.11.0` NDJSON audit stream (`?download=1` for attachment) |

See [Configuration and CLI reference](https://github.com/ejames-dev/NetDIFT/wiki/Configuration-and-CLI-Reference) for every CLI option, policy key, HTTP header, and library export.

## Developing

```bash
git clone https://github.com/ejames-dev/NetDIFT.git
cd NetDIFT

# Format, strict Clippy lints, full unit/integration test suite (38 tests), and release build
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release

# Smoke-test 8-step red-team demo & 5-cohort benchmark
./target/release/netdift demo --ecs-out out/netdift.ecs.jsonl --html out/forensic_report.html
./target/release/netdift bench --sessions 10
```

CI (`.github/workflows/ci.yml`) runs formatting, Clippy (`-D warnings`), tests, release build, and `demo`/`bench` smoke checks. Tagged releases (`v*.*.*`) cross-compile all 5 targets + `SHA256SUMS.txt` via `.github/workflows/release.yml`.

## Release history

| Version | Date | Theme |
| --- | --- | --- |
| `0.1.0` | 2026-11-28 | Initial release: 2D epistemic security lattice, strictly validated YAML/JSON policy & MCP/HTTP/A2A evaluator, domain-separated HMAC-SHA256 cross-agent provenance & single-use human declassification, hardened pure-stdlib HTTP/1.1 proxy & RFC 1035 UDP DNS entropy guard, ECS `v8.11.0` JSONL, zero-CDN HTML report, loopback Admin Console, 8-step demo, 5-cohort benchmark, and 5 cross-platform release binaries |

Post-`v0.1.0` on `main`: added Cloudflare Workers static showcase site (`site/`) with pre-rendered 8-step forensic HTML report (`demo-report.html`) and strict CSP `_headers`.

## Roadmap

Planned enhancements (from `README.md`):

- **Pure-Rust Linux eBPF (`aya`) daemon** — socket/cgroup enforcement sharing `netdift::lattice` and `netdift::policy`.
- **Optional TLS MITM / `CONNECT` inspection** — explicit enterprise CA pinning for HTTPS egress inspection.
- **Persistent multi-node state backend** — SQLite / Redis nonce and session store for horizontally scaled gateways.
- **OpenTelemetry (`OTLP`) span export** — alongside `ECS v8.11.0` JSONL audit logging.

## Further reading

- **Wiki guides:**
  - [DIFT lattice and policy engine](https://github.com/ejames-dev/NetDIFT/wiki/DIFT-Lattice-and-Policy-Engine) — formal 2D lattice laws, 5-rule attenuation pipeline, MCP inspection, provenance, and declassification
  - [Proxy and DNS enforcement](https://github.com/ejames-dev/NetDIFT/wiki/Proxy-and-DNS-Enforcement) — RFC 9112 anti-smuggling, anti-SSRF, RFC 1035 DNS entropy & high-water mode, and security boundaries
  - [Configuration and CLI reference](https://github.com/ejames-dev/NetDIFT/wiki/Configuration-and-CLI-Reference) — CLI flags, `default_policy.yaml` schema, Admin Console API, ECS schema, and Rust crate exports
- **Repository files:**
  - [`README.md`](https://github.com/ejames-dev/NetDIFT/blob/main/README.md) — project overview and quickstart
  - [`docs/ARCHITECTURE.md`](https://github.com/ejames-dev/NetDIFT/blob/main/docs/ARCHITECTURE.md) — formal IFC model and gateway design
  - [`policies/default_policy.yaml`](https://github.com/ejames-dev/NetDIFT/blob/main/policies/default_policy.yaml) — default origin classifications, MCP lists, and DNS thresholds
  - [`SECURITY.md`](https://github.com/ejames-dev/NetDIFT/blob/main/SECURITY.md) — defensive scope, hardening checklist, and vulnerability reporting
  - [`CHANGELOG.md`](https://github.com/ejames-dev/NetDIFT/blob/main/CHANGELOG.md) — release changelog
- **Complementary suite:**
  - [OodaTap](https://github.com/ejames-dev/OodaTap) — passive TLS-free detection of autonomous & hybrid OODA loops
  - [MirageGate](https://github.com/ejames-dev/MirageGate) — perimeter zero-LLM tarpit & cryptographic human-handoff attribution proxy
