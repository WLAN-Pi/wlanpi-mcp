# Authentication flow: OAuth 2.1, MCP edge validation, and legacy JWTs

This document explains how authentication works across `wlanpi-core`, `wlanpi-webui`, and `wlanpi-mcp`, covering interactive OAuth 2.1 clients, the stdio login CLI, and legacy static `getjwt` tokens.

## Component roles

| Component | Service user | Origin | Role |
|---|---|---|---|
| `wlanpi-core` | `root` | `https://wlanpi-<name>.local` (via webui nginx on `:443`) and `:31415` | OAuth 2.1 authorization server (metadata, DCR, token issuance, refresh rotation, revocation, `whoami`) and core REST/WebSocket resource server |
| `wlanpi-webui` | `wlanpi` | `https://wlanpi-<name>.local/oauth/authorize` (`:443`) | PAM login and OAuth consent UI; proxies protocol endpoints (`/.well-known/oauth-authorization-server`, `/oauth/token`, `/oauth/register`, `/oauth/revoke`) to `unix:/run/wlanpi_core.sock` |
| `wlanpi-mcp` | `wlanpi-mcp` | `https://wlanpi-<name>.local:8767/mcp` (nginx TLS front to `127.0.0.1:8768`) | MCP protected resource server (RFC 9728 metadata, edge token validation, Origin enforcement) and stdio OAuth CLI (`wlanpi-mcp login`, `logout`, `status`) |

Running `wlanpi-mcp` under its own unprivileged `wlanpi-mcp` user isolates it from the `wlanpi` user's sudoers access to `/usr/libexec/wlanpi-webui/get-core-token`.

## Flow A: Browser MCP clients (Claude Desktop via `mcp-remote`, `opencode`)

```mermaid
sequenceDiagram
    participant C as MCP Client (mcp-remote / opencode)
    participant M as wlanpi-mcp (:8767/mcp)
    participant W as wlanpi-webui (:443)
    participant A as wlanpi-core (root)

    C->>M: POST /mcp (no token)
    M-->>C: 401 WWW-Authenticate: Bearer resource_metadata="https://<host>:8767/.well-known/oauth-protected-resource/mcp"
    C->>M: GET /.well-known/oauth-protected-resource/mcp
    M-->>C: {resource, authorization_servers: ["https://<host>"], bearer_methods_supported: ["header"], scopes_supported: ["wlanpi"]}
    C->>W: GET /.well-known/oauth-authorization-server
    W->>A: proxy unix:/run/wlanpi_core.sock
    A-->>C: RFC 8414 metadata
    C->>W: POST /oauth/register (loopback redirect, token_endpoint_auth_method=none)
    W->>A: proxy to core
    A-->>C: client_id
    C->>W: Browser GET /oauth/authorize (code + PKCE S256 + state + resource)
    W->>A: POST /api/v1/oauth/internal/authorize
    W->>W: PAM login (/login) + consent screen (POST /oauth/authorize, CSRF)
    W->>A: POST /api/v1/oauth/internal/requests/{id}/decision
    W-->>C: 303 redirect to loopback callback (?code, state, iss)
    C->>W: POST /oauth/token (authorization_code + code_verifier)
    W->>A: proxy to core
    A-->>C: {access_token (1 h), refresh_token (30 d sliding / 90 d max)}
    C->>M: POST /mcp Authorization: Bearer <AT>
    M->>A: GET /api/v1/auth/whoami (on cache miss)
    A-->>M: {did, usr, cid, aud, scope, exp}
    M->>M: Check aud includes MCP resource; cache sha256(AT)
    M->>A: Forward Bearer <AT> to core :31415 API
    A-->>M: 200 + data
    M-->>C: 200 JSON-RPC result
```

## MCP edge validation and cache semantics (`BearerTokenMiddleware`)

`wlanpi_mcp/middleware/bearer_token.py` runs as pure ASGI middleware (not `BaseHTTPMiddleware`) so each downstream handler runs in the same asyncio task and keeps its `ContextVar` values isolated from concurrent requests.

### Public (unauthenticated) exemptions

Only these paths bypass the Bearer check:

- Exact RFC 9728 protected resource metadata paths (`PUBLIC_METADATA_PATHS`):
  - `GET /.well-known/oauth-protected-resource/mcp`
  - `GET /.well-known/oauth-protected-resource`
- Single-use download ticket prefixes (`TICKET_PATH_PREFIXES`):
  - `/pcap/<ticket>` (minted by `get_pcap_download_url`)
  - `/profiler-report/<ticket>` (minted by `get_profiler_reports`)

Every other HTTP request requires a validated Bearer token.

### Origin check on `/mcp`

The MCP SDK's built-in `enable_dns_rebinding_protection` stays off in `create_http_app` because the appliance answers to multiple host names behind nginx. Instead, `BearerTokenMiddleware` inspects the `Origin` header on `/mcp`:

- Requests without an `Origin` header pass (non-browser clients such as `mcp-remote`, `opencode`, and CLIs omit `Origin`).
- Requests with an `Origin` header must match an entry in `WLANPI_MCP_ALLOWED_ORIGINS` (comma-separated, empty by default), or the middleware rejects them with HTTP `403`.

### Validation cache (`TokenValidationCache`)

On an inbound Bearer token:

1. Compute `sha256(token)` (raw tokens are never stored in the cache or on `scope["user"]`).
2. Check the bounded LRU cache (`VALIDATION_CACHE_MAX_ENTRIES = 1024`). On a hit, dispatch immediately without calling `wlanpi-core`.
3. On a miss, call `GET /api/v1/auth/whoami` on `WLANPI_CORE_URL` with `Authorization: Bearer <token>` using an internal `httpx.AsyncClient` that never recurses through the middleware.
4. Check the returned `aud` claim:
   - If `aud` is present, it must contain `WLANPI_MCP_RESOURCE_URL` (normalized for scheme/host case, default port, and trailing slash).
   - If `aud` is absent (a legacy `getjwt` token), it is accepted when `WLANPI_MCP_ACCEPT_LEGACY_TOKENS=true` (the default).
5. Cache `sha256(token)` for `min(30 s, exp - now)`.

### HTTP 401 vs 503 and mid-request revocation

The status code distinguishes client credential failures from backend outages:

- **HTTP `401`** with `WWW-Authenticate: Bearer resource_metadata="..."` when no Bearer token is presented.
- **HTTP `401`** with `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."` when `whoami` returns `401`, when `aud` lacks the MCP resource, or when a cached token fails mid-request.
- **HTTP `503`** (without `WWW-Authenticate`) when `wlanpi-core` is unreachable (`httpx.TransportError`), returns a `5xx`, or returns an invalid `whoami` payload. Answering `503` prevents OAuth clients from discarding valid tokens during a core restart or outage.

When a token is revoked inside the 30-second cache window, the next `tools/call` (or any request that hits core) receives `401` from `wlanpi-core` inside `CoreClient._send()`. `CoreClient` marks the per-request `TokenAuthState` (`current_auth_state` contextvar) invalid, which immediately evicts the `sha256(token)` cache entry. Because the daemon runs with `json_response=True`, nothing has been streamed when `http.response.start` reaches the middleware's ASGI `send` wrapper; the wrapper suppresses the pending 200 JSON-RPC error body and sends a real HTTP `401` with `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."`. OAuth clients therefore refresh or prompt re-login instead of surfacing a tool error. Session operations that do not call core (`initialize`, `tools/list`) can lag up to the 30-second cache TTL before returning `401`, which is a permitted propagation delay under [RFC 7009 section 2.2](https://www.rfc-editor.org/rfc/rfc7009#section-2.2) rather than a specification deviation.

## Flow B: Stdio mode and the OAuth CLI

In stdio transport (`python -m wlanpi_mcp --transport stdio`), there are no inbound HTTP headers. Use the built-in OAuth CLI (`wlanpi_mcp/oauth/` and `wlanpi_mcp/__main__.py`):

```bash
wlanpi-mcp login --core https://wlanpi-<name>.local --ca ~/.config/wlanpi/self-signed-wlanpi.cert
wlanpi-mcp status
wlanpi-mcp logout --core https://wlanpi-<name>.local
```

1. `wlanpi-mcp login` discovers RFC 8414 metadata, starts a single-request loopback listener on `127.0.0.1:<ephemeral>/callback`, opens your browser with the preseeded first-party client ID `wlanpi-mcp-cli`, PKCE `S256`, `state`, and `resource=https://wlanpi-<name>.local:31415`, exchanges the authorization code, and writes credentials to `$XDG_CONFIG_HOME/wlanpi-mcp/credentials.json` (directory mode `0700`, temp file created `0600` with `tempfile.mkstemp`, atomic `os.replace`, keyed per issuer).
2. `wlanpi-mcp status` prints the issuer, username (from the JWT `usr` claim), client ID, scope, and expiry status without printing token material.
3. `wlanpi-mcp logout` revokes the refresh token at `/oauth/revoke` and removes the issuer's stored credentials.

### Token precedence and stdio refresh (`CoreClient`)

`CoreClient` resolves the outbound token in this order:

1. Inbound HTTP request contextvar (`current_token`), used exclusively in HTTP daemon mode.
2. Stored OAuth credentials for the target issuer (`$XDG_CONFIG_HOME/wlanpi-mcp/credentials.json`).
3. Static `WLANPI_CORE_TOKEN` from config or environment.

Capture WebSocket tools (`wlanpi_mcp/tools/capture.py`, `wlanpi_mcp/tools/capture_file.py`) use the same precedence via `CoreClient.current_token()` and send the token in the first WebSocket auth message (never in the URL).

Refresh and retry behavior differs strictly by transport:

- **HTTP daemon mode**: `CoreClient` never reads stored OAuth credentials and never retries on `401`.
- **Stdio mode with stored OAuth credentials**: `CoreClient` refreshes proactively when fewer than 60 seconds remain, and refreshes and retries at most once on `401` (serialized with an `asyncio.Lock`). Rotated refresh tokens are persisted atomically; an `invalid_grant` response clears stored credentials for that issuer, while a `503` (for example, NTP unset after reboot) preserves them.

## Legacy / machine-to-machine tokens (`getjwt` and `WLANPI_CORE_TOKEN`)

Static JWTs minted with `sudo getjwt <device_id>` remain supported unchanged:

- **HTTP clients**: send `Authorization: Bearer <jwt>` on `/mcp`. Tokens without an `aud` claim pass edge validation while `WLANPI_MCP_ACCEPT_LEGACY_TOKENS=true`.
- **Stdio mode**: set `WLANPI_CORE_TOKEN` in the environment or `/etc/wlanpi-mcp/config.env` when no OAuth credentials are stored for the issuer.

## Stateless transport and request isolation

`create_http_app()` configures streamable HTTP on `/mcp` with `stateless_http=True` and `json_response=True`. Every `POST /mcp` is self-contained with no server-side MCP session, avoiding stranded clients after daemon restarts or idle gaps. `BearerTokenMiddleware` still publishes a `sha256(token)` principal on `scope["user"]` so session binding holds if stateful mode is ever enabled.

## Tested client versions

Client discovery, DCR payloads, callback shapes, and TLS trust environment variables were empirically verified against a local HTTPS mock server with these pinned versions:

| Client | Runtime | Callback redirect shape | DCR compatibility | TLS trust env vars |
|---|---|---|---|---|
| `mcp-remote@0.17.2` | Node `v22.22.1` | `http://localhost:<port>/oauth/callback` on macOS and Linux (`http://127.0.0.1:<port>/oauth/callback` on Windows); deterministic hash-derived port in `3335..49150` (probes up to 8 consecutive ports; callback server binds `127.0.0.1`) | Sends `token_endpoint_auth_method: "none"` and `scope: "wlanpi"` (read from PRM `scopes_supported`); extra RFC 7591 fields safely ignored; stores tokens in `~/.mcp-auth/mcp-remote-v1/` (`0600` files) | `NODE_EXTRA_CA_CERTS` |
| `opencode v2.4.3` | `Bun v1.4.4` | Registers both `http://127.0.0.1:<port>/callback` and `http://localhost:<port>/callback` on an ephemeral port | Sends `token_endpoint_auth_method: "none"` and `scope: "wlanpi"`; both loopback URIs accepted by core DCR; set `"oauth": false` on static-header entries to disable OAuth auto-detection | `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE` (both empirically confirmed under Bun) |

End-to-end browser login and consent (Chrome, Firefox, Safari), silent refresh after an MCP edge HTTP `401`, refresh-token retention across an HTTP `503` reboot or NTP-unset window, and Windows `.local` mDNS resolution remain hardware-pending until verified against a live WLAN Pi device.

## Recorded phase-1 deviations

The three OAuth pull requests (`wlanpi-core`, `wlanpi-webui`, and `wlanpi-mcp`) target MCP authorization specification revision `2025-06-18`. Two newer revisions exist (`2025-11-25` and the current revision `2026-07-28`); the MUST and MUST NOT rules quoted below read the same across all three revisions (`2025-06-18`, `2025-11-25`, and `2026-07-28`). Full details live in `wlanpi-core` `docs/oauth/deviations.md`.

1. **Token passthrough**: In section "Access Token Privilege Restriction" ([2025-06-18 `authorization.mdx` line 368](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/1df64b25288f208a4a5f82558f968197053e2cf2/docs/specification/2025-06-18/basic/authorization.mdx#L368), [2026-07-28 `authorization/security-considerations.mdx` line 126](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/1df64b25288f208a4a5f82558f968197053e2cf2/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx#L126)), the specification states: "The MCP server **MUST NOT** pass through the token it received from the MCP client." `wlanpi-mcp` forwards the client's access token to `wlanpi-core` rather than exchanging it. Accepted in phase 1 because `wlanpi-core` is both the issuer and the sole upstream on a single-owner appliance, the token's `aud` explicitly lists both resources, and core rejects tokens whose `aud` lacks the core API. Phase 2 replaces this with RFC 8693 token exchange.
2. **Accepting legacy tokens with no `aud`**: In the same section, "Access Token Privilege Restriction" ([2025-06-18 `authorization.mdx` line 366](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/1df64b25288f208a4a5f82558f968197053e2cf2/docs/specification/2025-06-18/basic/authorization.mdx#L366), [2026-07-28 `authorization/security-considerations.mdx` line 124](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/1df64b25288f208a4a5f82558f968197053e2cf2/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx#L124)), the specification states: "MCP servers **MUST** only accept tokens specifically intended for themselves and **MUST** reject tokens that do not include them in the audience claim or otherwise verify that they are the intended recipient of the token." `WLANPI_MCP_ACCEPT_LEGACY_TOKENS` defaults to `true` in phase 1 (an owner decision so existing `getjwt` setups keep working after upgrade). Setting `WLANPI_MCP_ACCEPT_LEGACY_TOKENS=false` enforces the rule.
3. **Multi-audience tokens**: Browser MCP logins issue tokens with `aud = [core API, MCP resource]` so one login serves both hops.
4. **Open DCR on the LAN (deprecated in 2026-07-28)**: Any LAN client can dynamically register a loopback-redirect public client. Risk is bounded by PAM login, an unverified-client consent badge, a 256-client cap with idle eviction, per-IP rate limiting, and the `OAUTH_DCR_ENABLED=false` kill switch. Revision `2025-11-25` downgraded DCR to **MAY** (and made Client ID Metadata Documents a **SHOULD**), and revision `2026-07-28` deprecates DCR ([`client-registration.mdx` lines 138 to 151](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/1df64b25288f208a4a5f82558f968197053e2cf2/docs/specification/2026-07-28/basic/authorization/client-registration.mdx#L138-L151), removal on or after `2027-07-28`). Client ID Metadata Documents are tracked in `WLAN-Pi/wlanpi-core#516`; core ignores `application_type` at registration.
5. **Origin check replacing SDK DNS-rebinding protection**: `enable_dns_rebinding_protection` stays off because the appliance answers to multiple host names; `BearerTokenMiddleware` enforces `WLANPI_MCP_ALLOWED_ORIGINS` on requests that carry an `Origin` header.
6. **`OAUTH_ENABLED=false` kill switch does not propagate to `:8767`**: `OAUTH_ENABLED=false` in `/etc/wlanpi-core/config.env` is core's emergency kill switch and staged-rollout toggle. `wlanpi-mcp` runs as a separate user without reading core's config or making unauthenticated probes to core, so `:8767` continues serving static RFC 9728 metadata (`200`) and `WWW-Authenticate: Bearer resource_metadata="..."` on `401` pointing at core's `404` authorization server metadata. Core still blocks all OAuth endpoints (`404`) and OAuth access tokens (`401`), so no OAuth flow or tool call can succeed while legacy `getjwt` tokens keep working if enabled.

Note on edge validation caching: `wlanpi-mcp` validates tokens through core's `GET /api/v1/auth/whoami` and caches a good answer for up to 30 seconds. That window is a permitted propagation delay under [RFC 7009 section 2.2](https://www.rfc-editor.org/rfc/rfc7009#section-2.2), not a specification deviation: `tools/call` receives HTTP `401` immediately and evicts the cache entry, while session operations that do not call core (`initialize`, `tools/list`) can lag up to the 30-second TTL.
