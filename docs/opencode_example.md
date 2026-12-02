# Connect opencode to the WLAN Pi MCP server

Configure `opencode` to reach the WLAN Pi MCP server as a remote MCP endpoint over HTTPS.

OAuth 2.1 login activates once your WLAN Pi runs the matching `wlanpi-core`, `wlanpi-webui`, and `wlanpi-mcp` OAuth releases. Until then, use the legacy static token configuration below.

## Prerequisites

Copy the WLAN Pi's self-signed TLS certificate from the device to your workstation:

```bash
scp wlanpi@wlanpi-<name>.local:/etc/nginx/ssl/self-signed-wlanpi.cert ~/.config/wlanpi/self-signed-wlanpi.cert
```

Trust the same certificate in your OS certificate store so your browser accepts `https://wlanpi-<name>.local/oauth/authorize` during login.

Use the `.local` hostname (`wlanpi-<name>.local`), not a raw LAN IP address. The device certificate SANs cover `.local` names, and the OAuth issuer matches `https://wlanpi-<name>.local`.

## OAuth 2.1 configuration (recommended)

Add a remote MCP entry without a static `Authorization` header in `~/.config/opencode/opencode.json` (or a project `opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "wlanpi": {
      "type": "remote",
      "url": "https://wlanpi-<name>.local:8767/mcp",
      "enabled": true
    }
  }
}
```

Export `NODE_EXTRA_CA_CERTS` pointing at the copied device certificate (never set `NODE_TLS_REJECT_UNAUTHORIZED=0`), then authenticate:

```bash
export NODE_EXTRA_CA_CERTS="$HOME/.config/wlanpi/self-signed-wlanpi.cert"
opencode mcp auth wlanpi
```

`opencode` discovers the RFC 9728 protected resource metadata on `:8767`, discovers the RFC 8414 authorization server metadata on `https://wlanpi-<name>.local`, registers a public loopback client, and opens your browser for PAM login and consent. After you approve access, launch `opencode` with `NODE_EXTRA_CA_CERTS` set:

```bash
NODE_EXTRA_CA_CERTS="$HOME/.config/wlanpi/self-signed-wlanpi.cert" opencode
```

When an access token expires or is revoked, the MCP server returns HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."` so `opencode` refreshes automatically or prompts you to re-authenticate.

## Legacy / machine token configuration (`getjwt`)

For devices that do not yet run the OAuth release, or for static `sudo getjwt` tokens, configure the `Authorization` header with the `opencode mcp add` CLI or in `opencode.json`:

```bash
opencode mcp add wlanpi --url https://wlanpi-<name>.local:8767/mcp --header "Authorization=Bearer <your-wlanpi-core-jwt>"
```

Equivalent `opencode.json` entry:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "wlanpi": {
      "type": "remote",
      "url": "https://wlanpi-<name>.local:8767/mcp",
      "enabled": true,
      "headers": {
        "Authorization": "Bearer {env:WLANPI_TOKEN}"
      }
    }
  }
}
```

Launch `opencode` with `WLANPI_TOKEN` and `NODE_EXTRA_CA_CERTS` set:

```bash
WLANPI_TOKEN="<your-wlanpi-core-jwt>" NODE_EXTRA_CA_CERTS="$HOME/.config/wlanpi/self-signed-wlanpi.cert" opencode
```
