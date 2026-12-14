# Guidance for coding agents

Follow the org-wide agent guidance in [WLAN-Pi/developers](https://github.com/WLAN-Pi/developers/blob/main/agents/AGENTS.md).

Read this first.

## Every change

- Comments explain why, not what. Keep a comment only for what the code
  cannot show: an outside constraint with its source, a `TODO` with an issue
  link, or a `ponytail:` note. No commented-out code, banners or change
  narration. The `comment lint` CI job checks added lines with
  `comment_lint.py` from WLAN-Pi/developers; `comment-ok: <reason>` on a line
  allows a real exception.
- Prove it works: nothing is done until it is verified. Fill in the
  "How it was verified" section of the PR template with the commands you
  ran, what they showed, and what you did not run.
- Subtract before you add: remove first, then build. Delete the dead code,
  unused dependencies and stale docs that a change makes obsolete before
  adding new ones.
- Document architectural decisions that are consequential or difficult to
  infer from the code. Explain why they were made, what constraints they
  impose and when relevant, their trade-offs. Remove obsolete decisions.

## What this repo is

An MCP server that exposes WLAN Pi capabilities to AI assistants. The server
is a thin bridge to the wlanpi-core API on `https://localhost:31415`.

- Every tool and resource goes through the wlanpi-core API. Nothing runs a
  local subprocess or reads a local file. A capability with no wlanpi-core
  endpoint gets the endpoint added in wlanpi-core first.
- Packet capture uses the wlanpi-core WebSocket (`/api/v1/streaming/capture`)
  with the same host and JWT. The streaming and file-backed capture tools
  (`tools/capture.py`, `tools/capture_file.py`) are the one exception to the
  no-local-file rule: they write and read pcapng files only under
  `Settings.PCAP_CAPTURE_DIR`, through `wlanpi_mcp/capture/storage.py`.

## Authentication

- In phase 1, the server keeps JWT passthrough to wlanpi-core while validating
  tokens at the MCP edge so OAuth clients receive HTTP 401 instead of HTTP 200
  JSON-RPC tool errors when a token expires or is revoked. See
  `docs/auth-flow.md` for the full sequence and recorded phase-1 deviations.
- `middleware/bearer_token.py` rejects tokenless requests with 401 and
  `WWW-Authenticate: Bearer resource_metadata="..."`, enforces the `/mcp`
  `Origin` check against `WLANPI_MCP_ALLOWED_ORIGINS` (empty by default;
  non-browser clients without `Origin` pass), validates tokens on cache miss
  via wlanpi-core's `GET /api/v1/auth/whoami`, and caches `sha256(token)` for
  `min(30 s, exp - now)` in `TokenValidationCache` (1024 entries). Tokens with
  an `aud` claim must include `WLANPI_MCP_RESOURCE_URL`; legacy `getjwt`
  tokens without `aud` are accepted while
  `WLANPI_MCP_ACCEPT_LEGACY_TOKENS=true` (phase-1 default). When wlanpi-core
  is unreachable during validation, the middleware answers 503 (not 401).
- For valid requests, the middleware sets `current_token`, `current_request`,
  and `current_auth_state` (`TokenAuthState`) in `auth/token_context.py`, and
  concurrent requests with different tokens stay isolated
  (`tests/test_server.py`). The middleware is pure ASGI, not
  `BaseHTTPMiddleware`, so the downstream app runs in the same task and sees
  the contextvars.
- If wlanpi-core returns 401 mid-request during a tool or resource call,
  `CoreClient` marks `current_auth_state` invalid and evicts the cache entry,
  and the middleware's ASGI `send` wrapper converts the pending 200 JSON-RPC
  response into HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token",
  resource_metadata="..."` (`json_response=True`).
- `CoreClient` never reads stored OAuth credentials and never retries on 401
  in HTTP daemon mode. In stdio mode (no HTTP headers), token precedence is
  inbound request contextvar (HTTP mode) > stored OAuth credentials from
  `wlanpi-mcp login` (`wlanpi_mcp/oauth/`, `$XDG_CONFIG_HOME/wlanpi-mcp/credentials.json`,
  `0700`/`0600` via `mkstemp` and atomic replace) > `WLANPI_CORE_TOKEN`. For
  stored stdio OAuth credentials only, `CoreClient` refreshes proactively when
  fewer than 60 s remain and refreshes and retries at most once on 401.
- `BearerTokenMiddleware` exempts only exact RFC 9728 protected resource
  metadata paths (`PUBLIC_METADATA_PATHS`:
  `/.well-known/oauth-protected-resource` and
  `/.well-known/oauth-protected-resource/mcp`) and one-time ticket prefixes
  (`TICKET_PATH_PREFIXES`).
- The daemon transport is stateless streamable HTTP on `/mcp`, set in
  `create_http_app()` in `server.py`, the one place for transport settings.
  Every `POST /mcp` is a complete exchange, so a client that reconnects after
  a restart cannot strand a session. Do not add a session-holding transport
  without proving the per-token binding: the middleware publishes a
  `sha256(token)` principal on `scope["user"]` for that case.
- The capture WebSocket uses the same token precedence via
  `CoreClient.current_token()` and sends the token as the first message
  (`{"command":"auth","token":...}`). Never put the token in the WebSocket URL.

## Download tickets

`get_pcap_download_url` and `get_profiler_reports` links are the only tokens
the server mints:

- A ticket is random, single use (popped on first use), held only in memory,
  and expires after `DOWNLOAD_TTL_S` (300 s). A ticket is minted only after
  wlanpi-core accepts the caller's JWT (`GET /api/v1/system/device/info` in
  `download_links.py`).
- `BearerTokenMiddleware` lets `/pcap/` and `/profiler-report/`
  (`TICKET_PATH_PREFIXES`) through without a JWT because each route checks
  the ticket itself. `/pcap/<ticket>` and `/profiler-report/<ticket>` must
  stay the only routes under those prefixes (`tests/test_server.py`).
- A pcap ticket names one file inside `PCAP_CAPTURE_DIR`. A profiler-report
  ticket holds a snapshot of the bytes, capped at `MAX_DOWNLOAD_BYTES` per
  call, and never names a path.
- The `curl` command uses the request's `Host` header. `download_links.py`
  checks the host against a host[:port] pattern and builds the base URL, and
  every argument is `shlex.quote`d. Reuse `download_links.py` for any new
  one-time link.

## Commands

```bash
pip install -e ".[testing]"
pytest tests/test_auth.py::test_passes_token_to_downstream_context
python -m wlanpi_mcp --transport stdio
python -m wlanpi_mcp --transport streamable-http
dpkg-buildpackage -us -uc
```

`asyncio_mode = auto` is set, so async tests need no marker. The streamable
HTTP transport is how systemd runs the daemon (`debian/wlanpi-mcp.service`).

## Code layout

- `server.py` `create_server()` registers every module. Each module in
  `tools/` and `resources/` has one `register(mcp, client)` function, and each
  module in `prompts/` has `register(mcp)`. A new capability is a new module
  plus a `register()` call.
- `client/core_client.py` `CoreClient` is the one httpx client for
  wlanpi-core. A non-2xx raises `CoreAPIError` with the status and detail of
  wlanpi-core; keep that detail in the tool error. Each wlanpi-core failure
  class (`CoreAPIError`, `CoreUnavailableError`, `CoreBadResponseError`,
  `MissingTokenError`) is a `ToolError` and a `ResourceError` and keeps its
  httpx or stdlib base. The client then sees what wlanpi-core said instead of
  a bare "Error executing tool".
- Tools return `{"error": "..."}` dicts rather than raising, except
  `fetch_pcap_file` and failures from wlanpi-core. `fetch_pcap_file` returns
  one `EmbeddedResource` blob and raises `ToolError`; the tool is registered
  with `structured_output=False`, because structured output sends the pcap
  twice (#50).
- `config.py` has no service allowlist: `list_allowed_services` reads the
  allowlist from wlanpi-core, and wlanpi-core enforces the allowlist on every
  `/service/*` call. `ALLOW_POWER_CONTROL` (default true) gates
  `reboot_device` and `shutdown_device`.
- Every `@mcp.tool` passes `annotations=hints.READ_ONLY`, `ADDITIVE` or
  `DESTRUCTIVE` (`tools/hints.py`). Add each new tool to
  `tests/test_tool_annotations.py`.
- Tool docstrings are the descriptions the model reads. Write them for the
  model.
- `capture/pcapng.py` and `capture/dot11.py` are vendored from wlanpi-core
  `tools/capture_harness/capture_harness.py` and extended here. Re-sync the
  shared parsing logic, keep the local extensions, and do not add scapy or
  dpkt.
- A capture lives with its WebSocket. An owner stops and closes the capture
  in a `finally`, and every result states `role`, `session_id` and `config`.
  `capture_scan` subscribes when another session owns the interface.
- `CHANNEL_SET_FAILED` events are not fatal and go into `channel_issues`; a
  partial capture must not be reported as complete.
- `max_frames` bounds the per-frame records only: 0 returns counts only, and a
  negative value returns every frame. Frame counts are always exact.
- The streaming tools also write the raw pcapng to the capture directory
  through `storage.try_open_capture_file`, best effort, so a storage problem
  never breaks a capture.
- The file capture handle is `capture_id`, not `session_id`; some clients drop
  a tool argument named `session_id`. `session_id` stays only as an alias for
  existing callers. The filename embeds the id
  (`capture-<stamp>-<id>.pcapng`), so a capture is found on disk after the
  in-memory registry is gone. Test tools through `tool.run(args)`, not only
  `.fn(...)`.
- `get_profiler_reports` keeps the arguments and result shape that existing
  callers use. The tool needs wlanpi-core 2.4.8 or later; a 404 on the file
  listing becomes an upgrade message.

## Deployment

The Debian package (`debian/`) is built with dh-virtualenv into
`/opt/wlanpi-mcp`, depends on `wlanpi-core`, and runs as the dedicated
`wlanpi-mcp` system user through `debian/wlanpi-mcp.service` (streamable HTTP,
config from `/etc/wlanpi-mcp/config.env`, example in
`install/etc/wlanpi-mcp/config.env.example`).

## Branch and PR rules

- PRs target `main` (the default branch).
- Always branch from `main`, never from another PR branch. When `main`
  moves, merge `main` into your branch. Do not rebase or force-push a shared
  branch, and do not stack PR branches.
- One concern per PR. Size is a soft target: above 500 changed lines, add a
  `Review order` section to the description; above 1,000 is fine when the
  change is cohesive. Split only at real seams, never to hit a number. Put
  moves and formatting in separate commits from behavioral changes. Full policy:
  [developer guide](https://github.com/WLAN-Pi/developers/blob/main/CONTRIBUTING.md#pr-size-and-scope).
- Only a release pull request edits `debian/changelog` or
  `wlanpi_mcp/__version__.py`. A fix or a feature pull request leaves
  both unchanged. Do not add a Debian revision `-N`. The release sets
  both files to the same `major.minor.patch`. Follow
  [Land a Fix and Cut a Release](https://github.com/WLAN-Pi/developers/blob/main/RELEASING.md).
- The dev-build stamp is planned. It is not live yet. When it is, CI
  writes `X.Y.Z~dev<YYYYMMDD>.<run_id>.<run_attempt>+g<sha>` in the build
  workspace, uploads that `.deb` to Packagecloud `wlanpi/dev`, and does
  not tag it. Under that same CI, the release pull request uploads to
  `wlanpi/main` and tags `v<version>`.

## Tooling and gates

All checks run through tox and are wired into CI workflows:
`python-lint-police.yml` (lint), `python-format-police.yml` (formatcheck),
`test-python-package.yml` (tests).

Before committing, run the gates that your change touches:

- `tox -e lint` : `ruff check wlanpi_mcp tests` then `mypy wlanpi_mcp`
- `tox -e formatcheck` : `ruff format --check wlanpi_mcp tests`
- `tox` : the py313 test suite plus coverage

`tox -e format` rewrites the tree with `ruff format` when the check fails.

### Rules that bite

1. **mypy runs against the installed package.** The `lint` env deliberately
   omits `skip_install` so tox installs the package and its runtime deps;
   that is what lets mypy resolve `mcp`, `uvicorn`, `httpx`, and so on. Do
   not add `skip_install = true` to `[testenv:lint]`, or every import becomes
   `import-not-found`.
2. **No bare generic annotations.** `mypy.ini` sets `disallow_any_generics`,
   so `dict`, `set`, `list`, and `tuple` need explicit type arguments.
   Follow the existing convention: JSON payloads are `dict[str, Any]`.
   Add `Any` to the existing `typing` import rather than a new import line.
3. **MCP docstrings are user-facing.** The MCP SDK serves each tool's,
   resource's, and prompt's `__doc__` verbatim as its description to every
   client. A missing or vague docstring shows up directly in the client's
   `tools/list`. ruff enforces Google-convention docstrings (D100-D106, D205,
   D401, D415) on the package; `tests/**` is exempt from the presence rules
   because test names self-describe.
4. **Line length is owned by the formatter.** `E501` is disabled; let
   `ruff format` wrap long lines. Do not hand-wrap to satisfy a linter that
   is off.
5. **Coverage artifacts are never committed.** `.coverage`, `coverage.xml`,
   and `coverage.svg` regenerate on every `tox` run and are gitignored.
   Do not `git add` them.
6. **Whitespace is handled by ruff** (W291/W293). There are no whitespace
   scripts; do not reintroduce them.

## Documentation

Write technical documentation using Diátaxis. Use clear, direct,
task-oriented prose. Verify all technical statements against the repository.
Do not invent behavior.

### House style

- Address the reader as "you."
- Use present tense and active voice.
- Put commands in fenced code blocks; put expected output immediately after.
- Use literal spelling for commands, paths, flags, config keys, and values.
- Never use emdashes; use commas or parentheses, or rewrite the sentence.
- Avoid filler such as "simply," "just," "obviously," and "easy."
- Link to the canonical reference instead of duplicating option details.