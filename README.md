# TLSGuard x402 — Deterministic X.509 PEM, mTLS Config & Live TLS Handshake Auditor

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-tlsguard-x402-fb48e2b4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-tlsguard-x402-fb48e2b4)

TLS misconfigurations — `rejectUnauthorized: false`, `TLSv1.0`/`1.1` downgrades, 1024-bit keys, missing intermediate chains, or missing DNS CAA records — silently expose APIs to 0-click MITM and cause sudden cert outages. **TLSGuard x402** provides deterministic static config & X.509 PEM inspection (`<5ms`, zero network) plus SSRF-safe live TLS handshake, CAA & HSTS auditing.

## Links
- **Live Portal & Scanner:** https://tlsguard.psyverse.fun
- **MCP Endpoint (Streamable HTTP):** https://tlsguard.psyverse.fun/mcp
- **x402 Catalog:** https://tlsguard.psyverse.fun/.well-known/x402.json
- **OpenAPI 3.1 Spec:** https://tlsguard.psyverse.fun/openapi.json
- **All-Tools Sovereign AI Bundle ($59):** https://sovereign-ai.psyverse.fun
- **Sovereign Payment Portal:** https://psyverse.fun/payment

## Paid x402 Endpoints (Base Mainnet USDC -> `0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C`)
- `POST /api/tls/audit-config` — `$0.002` USDC — Audit PEM certs, Nginx, Caddy, Node, Python, Go, or K8s TLS/mTLS snippets
- `POST /api/tls/audit-host` — `$0.003` USDC — SSRF-safe live TLS handshake, X.509 chain, SAN, cipher, ALPN, HSTS & DNS CAA check
- `GET /api/tls/fixtures` — `$0.002` USDC — 5 calibrated vulnerable & hardened TLS/X.509 regression fixtures

## Zero-Network CLI & Stdio MCP
```bash
npx -y github:gewenbo01-debug/tlsguard-x402 --audit --sample
npx -y github:gewenbo01-debug/tlsguard-x402 --audit /etc/nginx/sites-enabled/default
npx -y github:gewenbo01-debug/tlsguard-x402 --host tlsguard.psyverse.fun
npx -y github:gewenbo01-debug/tlsguard-x402 --stdio
```

## Self-Hosted $19 MIT Kit (`tlsguard-hardening-kit-v1.0.zip`)
Includes 6 zero-dependency MIT files (TLS/PEM auditor module, GitHub Action PR gate, Nginx/Caddy/Node TLS 1.3 + mTLS hardening baselines, live cert expiry & CAA watchdog) unlockable via 5-chain USDC/USDT or PayPal.
