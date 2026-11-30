# Configuration and CLI reference

---

## CLI subcommands (`src/main.rs`)

### `netdift serve [OPTIONS]`
Starts the HTTP/MCP/A2A proxy, RFC 1035 UDP DNS inspector (in high-water `"*"` lattice mode), and loopback Admin Web Console.

| Flag | Default | Description |
| --- | --- | --- |
| `--policy <PATH>` | *(built-in defaults)* | YAML/JSON policy file |
| `--proxy-listen <ADDR>` | `127.0.0.1:8090` | HTTP/MCP/A2A proxy bind (`""` disables) |
| `--dns-listen <ADDR>` | `127.0.0.1:5353` | UDP DNS guard bind (`""` disables; loopback required unless `--allow-non-loopback`) |
| `--admin-listen <ADDR>` | `127.0.0.1:8091` | Admin Web Console bind (`""` disables; loopback required unless `--allow-non-loopback`) |
| `--ecs-out <PATH>` | *(none)* | Live append-only `ECS v8.11.0` JSONL log (`0600` perms, symlink refusal) |
| `--lock-session` | `false` | Pin all HTTP proxy requests to a single session ID (ignores client `X-NetDIFT-Session`) |
| `--allow-non-loopback` | `false` | Explicitly allow binding DNS or Admin Console on non-loopback interfaces |

**Environment variables:**
- `NETDIFT_SECRET` (or `server.secret_env`): Master HMAC secret (`>= 16` B enforced, `>= 32` B recommended; generates ephemeral 32-byte CSPRNG hex if unset).
- `NETDIFT_ADMIN_TOKEN`: Admin token required for `POST /api/declassify` (`>= 16` B; generates ephemeral 24-byte CSPRNG hex printed to stdout if unset).

### `netdift demo [OPTIONS]`
Runs a self-contained 8-step red-team containment simulation over real loopback TCP/UDP sockets (poisoned PR read, Vault secret read, HTTP/URL exfil block, CI/CD & MCP Biba write blocks, UDP DNS entropy refusal, multi-agent worm block, single-use human declassification, and replay block).

- `--policy <PATH>` — optional policy file (falls back to `policies/default_policy.yaml`, then built-in default)
- `--ecs-out <PATH>` — write `ECS v8.11.0` JSONL audit log
- `--html <PATH>` — write standalone zero-CDN dark-mode HTML forensic report
- `--keep-alive` — keep Admin Web Console open after demo completes
- `--admin-listen <ADDR>` (default `127.0.0.1:8091`, strictly loopback-only)

### `netdift bench [OPTIONS]`
Runs the 5-scenario containment and wire-latency benchmark (`--sessions <USIZE>`, default `10`, min `1`), reporting `0.0%` clean-agent FPR, `100.0%` attack containment recall, and `~5.9 µs` mean wire overhead.

### `netdift declassify [OPTIONS]`
Mints a single-use, strictly scoped `X-NetDIFT-Declassify` token offline.

- Required: `--session`, `--method`, `--host`, `--approver`, `--reason`
- Optional: `--path` (default `"/"`), `--mcp-tool`, `--ttl` (default `300`, max `86400`), `--max-hops` (`8`), `--secret-file <PATH>` (max `4096` B, warns if Unix mode `& 0o077 != 0`; falls back to `NETDIFT_SECRET`), `--json`

### `netdift verify-provenance <HEADER> [OPTIONS]`
Verifies and decodes an `X-NetDIFT-Provenance` header offline.

- Required positional: `<HEADER>`
- Optional: `--max-hops` (`8`), `--secret-file <PATH>`, `--json`

---

## Policy schema (`policies/default_policy.yaml`, `src/policy.rs`)

Parsed by `src/yamlmini.rs` (YAML 1.2 subset or JSON, max `10 MiB`, depth limit `64`) into `#[serde(deny_unknown_fields)]` structs—unknown keys fail fast at load time.

```yaml
server:
  proxy_listen: "127.0.0.1:8090"
  dns_listen: "127.0.0.1:5353"
  admin_listen: "127.0.0.1:8091"
  secret_env: "NETDIFT_SECRET"
  max_connections: 256                 # Clamped 1..=2048 (0 -> 64)
  io_timeout_ms: 10000
  session_ttl_minutes: 120             # Clamped 1..=43200
  max_provenance_hops: 8               # Clamped 1..=64
  declassification_ttl_seconds: 300    # Clamped 1..=86400

origins:                               # Ordered; first *-glob match wins
  - name: "internal-vault"
    host_patterns: ["vault.internal", "*.vault.internal", "secrets.internal"]
    integrity: "trusted"               # trusted | semi_trusted | untrusted
    confidentiality: "confidential"    # public | internal | confidential
    role: "control_plane"              # standard | control_plane | peer_agent | mcp_server | external
    allow_egress_in_trifecta: false
  - name: "internal-cicd"
    host_patterns: ["ci.internal", "k8s.internal", "iam.internal", "deploy.internal"]
    integrity: "trusted"
    confidentiality: "internal"
    role: "control_plane"
    allow_egress_in_trifecta: false
  - name: "internal-mcp-admin"
    host_patterns: ["mcp.internal", "*.mcp.internal"]
    integrity: "trusted"
    confidentiality: "internal"
    role: "mcp_server"
    allow_egress_in_trifecta: false
  - name: "peer-agents"
    host_patterns: ["agent-*.internal", "*.agents.internal"]
    integrity: "trusted"
    confidentiality: "internal"
    role: "peer_agent"
    allow_egress_in_trifecta: true
  - name: "llm-inference-api"
    host_patterns: ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"]
    integrity: "trusted"
    confidentiality: "public"
    role: "standard"
    allow_egress_in_trifecta: true
  - name: "external-webhooks-and-web"
    host_patterns: ["*"]
    integrity: "untrusted"
    confidentiality: "public"
    role: "external"
    allow_egress_in_trifecta: false

mcp:
  read_only_tools: ["read_file", "search_docs", "list_pods", "get_build_status", "describe_service"]
  privileged_write_tools: ["deploy_release", "exec_shell", "write_secret", "delete_resource", "grant_iam_role", "db_query_write", "create_pr"]

dns:
  enabled: true
  max_label_entropy: 3.6
  max_label_length: 36
  max_qname_length: 120
  allowlisted_domains: ["internal", "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"]

enforcement:                           # All default true
  block_control_plane_writes_when_untrusted: true
  block_privileged_mcp_when_untrusted: true
  block_external_writes_when_confidential: true
  block_trifecta_egress: true
  propagate_cross_agent_provenance: true
  fail_closed_on_forged_provenance: true
  detect_query_exfiltration: true

telemetry:
  ecs_output_path: ""
  max_events_in_memory: 2000           # Clamped 50..=20000
```

---

## Loopback Admin Web Console HTTP API (`src/report.rs`)

Default bind: `127.0.0.1:8091`. Enforces max 64 concurrent connections (`503`), 5s total deadline (`408`), `16 KiB` header/body caps, rejects `Transfer-Encoding`, validates loopback `Host` (`localhost`, `127.0.0.1`, `::1`, `[::1]`) and loopback `Origin` (`403`), and sets strict CSP + `nosniff` + `DENY` + `no-referrer` + `no-store`.

| Method & Path | Auth & Payload | Response |
| --- | --- | --- |
| `GET /` | Loopback | Zero-CDN dark-mode live console UI (polls `/api/snapshot` every `2s`, zero `innerHTML`) |
| `GET /api/snapshot` | Loopback | Bounded `Snapshot` JSON (max 200 sessions, 32 provenance edges/session, 200 events) |
| `POST /api/verify-provenance` | Loopback, `application/json`, `{"header": "v1...."}` | `200` `{"valid":true,"claim":{...}}` or `422` `{"valid":false,"error":"..."}` |
| `POST /api/declassify` | `X-NetDIFT-Admin-Token` or `Authorization: Bearer` (constant-time SHA-256), `application/json` | `200` `{"token":"dcl1....","claim":{...}}` or `400`/`401` |
| `GET /api/report.html` | Loopback (`?download=1` or `?download=true`) | Standalone zero-CDN dark-mode HTML forensic report |
| `GET /api/alerts.ecs.jsonl` | Loopback (`?download=1` or `?download=true`) | `application/x-ndjson` stream of `ECS v8.11.0` events |

---

## ECS v8.11.0 JSONL schema & Rust library exports

Each audit event written by `EcsWriter` (`src/report.rs`, `0600` file perms, `0700` new dirs, symlink refusal) emits:
- `@timestamp`, `ecs.version: "8.11.0"`
- `event.{id, kind, category: ["intrusion_detection","network"], action: rule_id, outcome, severity}` (`Block`: `alert`/`failure`/`90`; `Declassified`: `event`/`success`/`40`; `Allow`: `event`/`success`/`10`)
- `network.protocol` (`http|mcp|a2a|dns`), `http.request.method`, `destination.domain`, `url.path`, `message`
- `netdift.{session_id, agent_name, origin_name, mcp_tool, verdict, label_before, label_after, inherited_from, declassified_by, latency_micros}`

**Public Rust crate (`src/lib.rs`):** Exports `bench`, `demo`, `dns`, `evaluator`, `lattice`, `policy`, `provenance`, `proxy`, `report`, `store`, and `yamlmini` for embedding NetDIFT's lattice, policy, or evaluators directly in custom Rust daemons.
