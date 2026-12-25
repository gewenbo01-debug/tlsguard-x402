import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  TLSGUARD_GUIDES,
} from "./config.js";
import { generateTlsFixtures, getSampleConfigAudit, getSampleHostAudit } from "./tlsEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/tls/audit-config`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Audit X.509 PEM certs and Node/Python/Go/Nginx/Caddy TLS/mTLS configs for verification bypasses, weak keys & deprecated protocols ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditConfigAtomic,
        "X.509 PEM & TLS/mTLS config audit ($0.002 Base USDC)",
        `${baseUrl}/api/tls/audit-config`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/tls/audit-host`,
      pricing: "$0.003 USDC (Base)",
      description:
        "SSRF-safe live TLS handshake, X.509 chain, SAN match, cipher strength, ALPN, HSTS & DNS CAA enforcement audit ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditHostAtomic,
        "Live TLS handshake, X.509 chain, HSTS & DNS CAA audit ($0.003 Base USDC)",
        `${baseUrl}/api/tls/audit-host`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/tls/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated TLS/X.509 regression fixtures (Node/Python bypass, Nginx TLS 1.0 + RC4, Go InsecureSkipVerify, 1024-bit PEM, hardened TLS 1.3) ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated TLS/X.509 security test fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/tls/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic X.509 PEM, mTLS Config & Live TLS Handshake Auditor`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/config`,
    resources: [
      `${baseUrl}/api/tls/audit-config`,
      `${baseUrl}/api/tls/audit-host`,
      `${baseUrl}/api/tls/fixtures`,
    ],
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Audit X.509 PEM certificates, mTLS/Nginx/Node/Go TLS configs, live TLS 1.3 handshakes, HSTS & DNS CAA records.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/tls/audit-config", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditConfigAtomic },
        { path: "/api/tls/audit-host", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditHostAtomic },
        { path: "/api/tls/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleConfig = getSampleConfigAudit("node_python_tls_bypass");
  const sampleHost = getSampleHostAudit();
  const sampleFixtures = generateTlsFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic X.509 PEM certificate, TLS/mTLS config, and SSRF-safe live TLS handshake + CAA/HSTS auditor via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/config, /api/sample/host, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002–$0.003). 3. Self-host the $19 TLSGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/config": {
        get: {
          operationId: "getSampleConfigAudit",
          summary: "Calibrated offline TLS config & X.509 PEM audit sample",
          security: [],
          responses: {
            "200": { description: "Sample TLS config audit JSON", content: { "application/json": { example: sampleConfig } } },
          },
        },
      },
      "/api/sample/host": {
        get: {
          operationId: "getSampleHostAudit",
          summary: "Calibrated offline live TLS handshake & CAA audit sample",
          security: [],
          responses: {
            "200": { description: "Sample live host TLS audit JSON", content: { "application/json": { example: sampleHost } } },
          },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleFixtures",
          summary: "Calibrated TLS/X.509 regression fixtures",
          security: [],
          responses: {
            "200": { description: "Fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
          },
        },
      },
      "/api/tls/audit-config": {
        post: {
          operationId: "auditTlsConfig",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit PEM certs and TLS/mTLS configs",
          responses: {
            "200": { description: "TLS config audit JSON", content: { "application/json": { example: sampleConfig } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/tls/audit-host": {
        post: {
          operationId: "auditTlsHost",
          summary: "Paid x402 endpoint ($0.003 Base USDC) for SSRF-safe live TLS handshake, X.509, HSTS & CAA check",
          responses: {
            "200": { description: "Live TLS audit JSON", content: { "application/json": { example: sampleHost } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/tls/fixtures": {
        get: {
          operationId: "getTlsFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 TLS/X.509 regression fixtures",
          responses: {
            "200": { description: "TLS fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic X.509 PEM certificate, mTLS/Nginx/Node/Go TLS config & SSRF-safe live TLS handshake, HSTS & DNS CAA auditor via x402 ($0.002 Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Free Endpoints & Discovery
- Landing & Interactive Scanner: ${baseUrl}/
- MCP Endpoint (Streamable HTTP, 4 read-only tools): ${baseUrl}/mcp
- Free Sample Config Audit: ${baseUrl}/api/sample/config
- Free Sample Host Audit: ${baseUrl}/api/sample/host
- Free Sample Kit (2-file ZIP): ${baseUrl}/api/sample-kit
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json

## Paid x402 Endpoints (Base Mainnet USDC -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/tls/audit-config ($0.002 USDC)
- POST ${baseUrl}/api/tls/audit-host ($0.003 USDC)
- GET ${baseUrl}/api/tls/fixtures ($0.002 USDC)

## Guides
${TLSGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}

## Self-Hosted MIT Kit & Bundle
- $19 6-File Hardening Kit (5-chain USDC/USDT + PayPal): ${baseUrl}/#kit
- All-Tools Bundle ($59): ${HUB_URL}
`;
}
