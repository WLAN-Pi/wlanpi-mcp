# Connect Claude Desktop to the WLAN Pi MCP server

Configure Claude Desktop to reach the WLAN Pi MCP server over HTTPS through `mcp-remote`.

OAuth 2.1 login activates once your WLAN Pi runs the matching `wlanpi-core`, `wlanpi-webui`, and `wlanpi-mcp` OAuth releases. Until then, use the legacy static token configuration below.

## Prerequisites

Copy the WLAN Pi's self-signed TLS certificate from the device to your workstation:

```bash
scp wlanpi@wlanpi-<name>.local:/etc/nginx/ssl/self-signed-wlanpi.cert ~/.config/wlanpi/self-signed-wlanpi.cert
```

Trust the same certificate in your OS certificate store so your browser accepts `https://wlanpi-<name>.local/oauth/authorize` during login.

Use the `.local` hostname (`wlanpi-<name>.local`), not a raw LAN IP address. The device certificate SANs cover `.local` names (not arbitrary LAN IPs), and the OAuth issuer matches `https://wlanpi-<name>.local`.

## OAuth 2.1 configuration (recommended)

With OAuth enabled on the device, no `--header` token is needed. Point `mcp-remote` at the `.local` MCP URL and set `NODE_EXTRA_CA_CERTS` to the copied certificate file. Do not set `NODE_TLS_REJECT_UNAUTHORIZED=0`.

Add this entry to your Claude Desktop `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "wlanpi": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://wlanpi-<name>.local:8767/mcp"
      ],
      "env": {
        "NODE_EXTRA_CA_CERTS": "/path/to/self-signed-wlanpi.cert"
      }
    }
  }
}
```

Restart Claude Desktop after saving the config. On the first connection, `mcp-remote` discovers the protected resource metadata at `https://wlanpi-<name>.local:8767/.well-known/oauth-protected-resource/mcp`, registers a dynamic client with a `http://localhost:<port>/oauth/callback` redirect, and opens your browser to the WLAN Pi login and consent page. After you sign in with a local `sudo`-group PAM account and click Approve, Claude Desktop lists tools such as `get_device_info` and `scan_wlan`.

When your access token expires or is revoked, the MCP server answers HTTP 401 with a `WWW-Authenticate` challenge and `mcp-remote` refreshes silently or prompts you to sign in again.

## Legacy / machine token configuration (`getjwt`)

For devices that do not yet run the OAuth release, or for non-interactive machine setups that use a static `wlanpi-core` JWT minted with `sudo getjwt`, pass the token in an `Authorization` header:

```json
{
  "mcpServers": {
    "wlanpi": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://wlanpi-<name>.local:8767/mcp",
        "--header",
        "Authorization: Bearer ${WLANPI_TOKEN}"
      ],
      "env": {
        "WLANPI_TOKEN": "<your-wlanpi-core-jwt>",
        "NODE_EXTRA_CA_CERTS": "/path/to/self-signed-wlanpi.cert"
      }
    }
  }
}
```

Legacy tokens carry no `aud` claim and remain accepted by default (`WLANPI_MCP_ACCEPT_LEGACY_TOKENS=true`).
