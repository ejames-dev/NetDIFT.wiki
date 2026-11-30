# DIFT lattice and policy engine

NetDIFT replaces probabilistic prompt-injection heuristics with deterministic wire-layer **Dynamic Information Flow Tracking (DIFT)** grounded in classical Biba integrity and Bell-LaPadula confidentiality lattices.

---

## 2D epistemic security lattice (`src/lattice.rs`)

Every active agent session carries a product-lattice `SecurityLabel = (Integrity, Confidentiality)` initialized to bottom element `SecurityLabel::CLEAN = (Trusted, Public)`:

- **Integrity axis (Biba — untrusted input taint):** `Trusted (0) ⊏ SemiTrusted (1) ⊏ Untrusted (2)`
- **Confidentiality axis (Bell-LaPadula — secret sensitivity):** `Public (0) ⊏ Internal (1) ⊏ Confidential (2)`
- **Monotonic join (`⊔`):** `a.join(b) = (max(a.integrity, b.integrity), max(a.confidentiality, b.confidentiality))`
  - Satisfies idempotence, commutativity, associativity, bottom identity (`CLEAN`), and strict monotonicity (exhaustively unit-tested over all 9 lattice elements).
  - **No downward transition exists in code:** There is intentionally no `meet`, downgrade, or reset method on `SecurityLabel` or `AgentSession`.
- **Lethal Trifecta & posture badges:**
  - `is_lethal_trifecta()` is true iff `(Untrusted, Confidential)`—the exact state where an agent has both ingested untrusted external content and read confidential internal data.
  - Posture badges: `CLEAN`, `ELEVATED` (`SemiTrusted ∨ Internal`), `CONFIDENTIAL`, `UNTRUSTED`, and `LETHAL_TRIFECTA`.

Each label escalation or peer taint inheritance appends a `ProvenanceEdge` to `AgentSession.provenance_chain` (bounded to `MAX_EDGES_PER_SESSION = 128`).

---

## Deterministic 5-rule evaluation pipeline (`src/evaluator.rs`)

Before forwarding any request, `Evaluator::evaluate_egress_with_body` runs in strict order:

1. **Origin classification:** Matches normalized host (lowercase, port & trailing dot stripped) against `policy.origins` (`*`-glob, first match wins). Unmatched hosts fail closed to synthetic `"unclassified-external"` (`Untrusted`, `Public`, `External`, `allow_egress_in_trifecta: false`).
2. **Fail-closed session table capacity (`src/store.rs`):** `MAX_ACTIVE_SESSIONS = 4096`. On saturation, expired sessions are pruned first, then up to 10% of oldest `CLEAN` sessions; **active tainted sessions are never silently evicted**. If all 4096 slots hold active tainted sessions, new sessions fail closed (`rule_id = "session_table_saturated"`).
3. **Inbound cross-agent provenance:** If `X-NetDIFT-Provenance` is present:
   - Valid HMAC-SHA256 & `hop_count <= max_hops`: joins `claim.label()` into the session (without double-incrementing `hop_count`).
   - Forged/malformed header (`fail_closed_on_forged_provenance: true`): escalates session to `(Untrusted, Public)` and immediately blocks (`rule_id = "forged_provenance_header"`).
4. **Mutating classifier (`is_mutating_request`):** Any HTTP method other than `GET`, `HEAD`, or `OPTIONS` (including WebDAV verbs like `MKCOL`), **or** any request carrying a non-empty body (including `GET` with a body).
5. **Capability attenuation rules (strict precedence):**

| # | Rule ID | Condition | Behavior |
| :---: | --- | --- | --- |
| 1a | `biba_mcp_fail_closed` | `Untrusted` session sending mutating call to `McpServer` with `Content-Encoding`, empty/missing body, malformed JSON, batch `> 256`, `> 1 MiB`, conflicting `params.name`/`params.tool`, or unsupported JSON-RPC method | **Block** (`allow_declassification = false`) |
| 1b | `biba_mcp_privileged_tool` | `Untrusted` session calling any MCP `tools/call` whose tool is not explicitly listed in `mcp.read_only_tools` (unknown tools fail closed as privileged) | **Block** (multi-tool batches disallow single-tool declassification) |
| 2 | `biba_control_plane_write` | `Untrusted` session issuing any mutating request to an `OriginRole::ControlPlane` origin | **Block** |
| 3 | `trifecta_egress_lock` | Session in `LETHAL_TRIFECTA` (`Untrusted ∧ Confidential`) targeting any origin with `allow_egress_in_trifecta: false` | **Block** (all verbs, including `GET` beacons) |
| 4 | `confidential_external_write` | `Confidential` session issuing any mutating request to `OriginRole::External` | **Block** |
| 5 | `query_exfil_block` | `Confidential` session sending `External` request matching: percent-decoded sensitive query key (`leak`, `secret`, `token`, `key`, `exfil`, `password`, `data`) with len `>= 10`; param value len `>= 16` & `H >= 3.3`; aggregate query len `>= 48` & `H >= 3.6`; or path segment len `>= 24` & `H >= 3.8` | **Block** |

Allowed MCP read-only JSON-RPC methods when untrusted (`MCP_READ_ONLY_METHODS`): `tools/list`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `ping`, `initialize`, `notifications/initialized`.

---

## Cross-agent provenance and human declassification (`src/provenance.rs`)

From master secret `K_master` (`>= 16` bytes, `>= 32` random bytes recommended via `NETDIFT_SECRET`), `ProvenanceCodec` derives two domain-separated HMAC-SHA256 subkeys:

```text
K_provenance = HMAC-SHA256(K_master, "netdift:v1:provenance")
K_declassify = HMAC-SHA256(K_master, "netdift:v1:declassify")
```

### `X-NetDIFT-Provenance` (Multi-agent worm containment)
- **Wire format:** `v1.<base64url(json(ProvenanceClaim))>.<base64url(HMAC-SHA256(K_provenance, "v1." + payload))>` (max `2048` B, constant-time `subtle::ConstantTimeEq`).
- **Outbound stamping:** Whenever an allowed/declassified request targets `OriginRole::PeerAgent`, NetDIFT strips any client-supplied provenance header, computes `next_hop = current_hop + 1` (failing closed with `provenance_hop_limit` if `next_hop > max_provenance_hops`), and stamps a fresh signed header.
- **Bidirectional inheritance:** Peer responses carrying `X-NetDIFT-Provenance` are also verified and joined back into the caller's session (forged or duplicate response headers fail closed to `Untrusted` and `403`).

### `X-NetDIFT-Declassify` (Single-use human break-glass checkpoints)
- **Wire format:** `dcl1.<base64url(json(DeclassificationClaim))>.<base64url(HMAC-SHA256(K_declassify, "dcl1." + payload))>` (max `2048` B, TTL capped at `86400s`, default `300s`).
- **Strict scoping:** Must match exact `session_id`, case-insensitive `method`, normalized `target_host`, segment-bounded `path_prefix` (rejecting `..`, `\`, `#`, `;`, `//`, and encoded `%2e/%2f/%5c/%00/%23/%3b/%25`), and **exact `mcp_tool` equality** (a token omitting `mcp_tool` cannot authorize an MCP tool call).
- **Single-use replay guard:** Atomic `jti` consumption in `SessionStore` (`MAX_NONCE_CACHE = 8192`, fail-closed on saturation). Overrides a single blocked call to `Verdict::Declassified` (`rule_id = "human_declassified"`) **without lowering session taint**.
