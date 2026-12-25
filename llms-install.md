# Install TLSGuard x402 MCP

## Option 1: Remote Streamable HTTP MCP
Point any MCP client (Claude Desktop, Cursor, Windsurf, OpenClaw, or custom agent) to:
- URL: `https://tlsguard.psyverse.fun/mcp`
- Transport: `streamable-http`

## Option 2: Zero-Network Local Stdio MCP
```json
{
  "mcpServers": {
    "tlsguard-x402": {
      "command": "npx",
      "args": ["-y", "github:gewenbo01-debug/tlsguard-x402", "--stdio"]
    }
  }
}
```

## Available Read-Only Tools
1. `audit_tls_config` — Audit PEM X.509 certificates and Node/Python/Go/Nginx/Caddy TLS configs (<5ms)
2. `audit_tls_host` — SSRF-safe live TLS handshake, X.509 chain, cipher, ALPN, HSTS & DNS CAA check
3. `generate_tls_fixtures` — Generate 5 calibrated vulnerable & hardened TLS/X.509 test fixtures
4. `get_tlsguard_health` — Inspect service status and Base USDC x402 pricing
