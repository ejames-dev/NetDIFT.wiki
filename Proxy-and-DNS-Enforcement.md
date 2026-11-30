# Proxy and DNS enforcement

NetDIFT enforces information-flow containment strictly at the wire layer using pure Rust `std::net` TCP and UDP servers with zero external async runtimes.

---

## HTTP/1.1, MCP & A2A forward proxy (`src/proxy.rs`)

Default bind: `127.0.0.1:8090`. Runs a non-blocking `TcpListener` spawning bounded worker threads guarded by an atomic `ConnectionPermit` (`server.max_connections`, default `256`, max `2048`; overflow returns `503 Service Unavailable`).

### Protocol scope and RFC 9112 anti-smuggling
- **Supported modes:** HTTP/1.1 and HTTP/1.0 forward/origin-form requests (`http://host[:port]/path` or `/path` with `Host`).
- **Disabled opaque tunnels (`v0.1.0`):** `CONNECT` returns `405 Method Not Allowed`; `https://` absolute-form proxy requests return `501 Not Implemented`. (Optional TLS MITM with enterprise CA pinning is on the roadmap.)
- **Hard limits & Slowloris defense:** Overall per-request I/O deadline (`io_timeout_ms`, default `10000ms`), `MAX_HEADER_BYTES = 64 KiB`, `MAX_HEADER_COUNT = 128`, `MAX_BODY_BYTES = 1 MiB`, `MAX_CHUNKED_WIRE_BYTES = 2 MiB`, `MAX_CHUNK_COUNT = 4096`, `MAX_TRAILER_BYTES = 8 KiB`, `MAX_RESPONSE_BYTES = 4 MiB`.
- **Rejected smuggling vectors (`400` / `501`):** `Content-Length` + `Transfer-Encoding`, conflicting `Content-Length`, `Transfer-Encoding` on HTTP/1.0, multiple or non-`chunked` `Transfer-Encoding`, duplicate `Host`, absolute-URI authority vs. `Host` mismatch, bare CR/LF or control characters, and duplicate `X-NetDIFT-*` control headers.
- **Session pinning (`--lock-session`):** When enabled for single-agent sidecars, ignores client-supplied `X-NetDIFT-Session` headers and pins all traffic to the configured session ID so a compromised agent cannot rotate session headers to escape taint.

### Header sanitization, anti-SSRF, and post-ingress join
1. **Blocked requests (`403 Forbidden`):** Immediately return JSON with `X-NetDIFT-Verdict: blocked`, `X-NetDIFT-Rule`, and `X-NetDIFT-Posture` without opening any upstream socket.
2. **Anti-SSRF check (`is_disallowed_external_ip`):** For non-overridden `OriginRole::External` requests, resolves all target IPs and blocks with `403` (`ssrf_private_ip_block`) if any resolved IP is IPv4 loopback (`127/8`), RFC 1918 private, link-local/IMDS (`169.254/16`), CGNAT (`100.64/10`), `0/8`, broadcast/multicast, or IPv6 loopback (`::1`), unspecified, multicast, link-local (`fe80::/10`), ULA (`fc00::/7`), IPv4-mapped (`::ffff:a.b.c.d`), or deprecated IPv4-compatible IPv6 targeting disallowed IPv4 space.
3. **Upstream header stripping:** Removes hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, `Proxy-Authorization`, `Proxy-Authenticate`, and headers named in `Connection:`), method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`), and all `X-NetDIFT-*` internal headers; rebuilds `Host` and `Content-Length`, forces `Connection: close`, and injects freshly signed `X-NetDIFT-Provenance` only for `PeerAgent` calls.
4. **Upstream response hardening:** Rejects `TE` + `CL` smuggling, conflicting `CL`, invalid chunk hex sizes, truncated chunks, or responses `> 4 MiB` with `502 Bad Gateway`. Strips any upstream-spoofed `X-NetDIFT-Verdict` and appends authoritative `X-NetDIFT-Verdict: allowed | declassified`.
5. **Post-ingress monotonic join:** After receiving an upstream response, joins the origin's `SecurityLabel` into the session (`L_sess ⊔= L_origin`) and verifies/inherits any `X-NetDIFT-Provenance` returned by a `PeerAgent`.

---

## RFC 1035 UDP DNS guard (`src/dns.rs`)

Default bind: `127.0.0.1:5353` (refuses non-loopback binds unless `--allow-non-loopback` is passed).

### High-water lattice mode (`"*"`)
Because raw UDP DNS packets do not carry HTTP session headers, `netdift serve` runs the DNS inspector in global `"*"` **high-water mode**, evaluating every DNS query against the lattice join across **all** non-expired active HTTP sessions (`SessionStore::high_water_label`).

### Parsing & anti-amplification hardening
- Silently drops runt packets (`< 12` bytes) and DNS responses (`QR == 1`) to prevent UDP amplification loops.
- Rejects `QDCOUNT != 1`, compression pointers (`(b & 0xC0) != 0`) inside query QNAMEs, labels `> 63` B, wire names `> 255` B, `> 128` labels, or embedded NUL bytes with a minimal 12-byte header-only `FORMERR` (`RCODE=1`, `QDCOUNT=0`).

### Tunneling detection & enforcement rules
A query is flagged `suspicious_tunnel` if any of the following trigger:
- Any single label has `len >= 16` and Shannon entropy `H >= max_label_entropy` (default `3.6`);
- Concatenated subdomain labels (`>= 2` labels above either the matched allowlist suffix or the registrable apex) have `concat.len() >= 20` and `H >= max_label_entropy` (defeating multi-label split tunneling);
- `max_label_len > max_label_length` (default `36`);
- `qname.len() > max_qname_length` (default `120`).

**Decision chain:**
1. `!policy.dns.enabled` → `RCODE=0 NOERROR` (`dns_disabled_allow`).
2. `!exact_allowlisted && label.confidentiality >= Confidential && suspicious_tunnel` → **`RCODE=5 REFUSED`** (`dns_entropy_exfil`). Crucially blocks secret smuggling under allowlisted suffixes (e.g., `<encoded-secret>.api.openai.com`) while permitting exact `api.openai.com`.
3. `!allowlisted && label.is_lethal_trifecta()` → **`RCODE=5 REFUSED`** (`dns_trifecta_egress`).
4. Otherwise → `RCODE=0 NOERROR` (`dns_allowlist` or `dns_allow`, returning synthetic `127.0.0.1` A record for `QTYPE=A`).

---

## Operational hardening checklist (`SECURITY.md`)

- Supply a high-entropy secret (`>= 32` random bytes) via `NETDIFT_SECRET` in production (`>= 16` bytes enforced minimum); never commit secrets to git.
- Keep `proxy_listen`, `dns_listen`, and `admin_listen` bound to loopback (`127.0.0.1`) unless explicitly isolated behind authenticated private networking.
- Use `--lock-session` on single-agent sidecar deployments so agents cannot spoof or rotate `X-NetDIFT-Session`.
- Treat `X-NetDIFT-Declassify` approvals as break-glass exceptions with short TTLs (`<= 300s`).
- Classify all internal Vault, CI/CD, Kubernetes, MCP, and peer-agent hostnames in `policies/default_policy.yaml` before rollout.
