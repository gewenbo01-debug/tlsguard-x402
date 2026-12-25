import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveTlsHost,
  auditTlsConfig,
  generateTlsFixtures,
  getSampleConfigAudit,
  getSampleHostAudit,
  validateConfigAuditInput,
  validateHostAuditInput,
} from "./tlsEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_tls_config",
    description:
      "Audit X.509 PEM certificates and Node/Python/Go/Nginx/Caddy/K8s TLS configs for rejectUnauthorized:false, verify=False, InsecureSkipVerify, weak RSA (<2048), missing SAN, TLS 1.0/1.1, weak ciphers, and leaked private keys.",
    annotations: {
      title: "X.509 PEM & TLS Config Security Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", description: "Raw PEM cert or TLS/mTLS config text" },
        format: {
          type: "string",
          enum: ["auto", "pem_cert", "nginx", "caddy", "nodejs", "python", "golang", "kubernetes"],
          description: "Optional explicit format (default auto)",
        },
        sourcePath: { type: "string", description: "Optional source path label (e.g. /etc/nginx/conf.d/app.conf)" },
        sample: { type: "boolean", description: "Return calibrated TLS bypass audit sample" },
      },
    },
  },
  {
    name: "audit_tls_host",
    description:
      "Perform an SSRF-safe live TLS handshake inspection on a public hostname to verify TLS 1.3 protocol, AEAD cipher, X.509 chain, expiry days, SAN match, HSTS preload, and DNS CAA records.",
    annotations: {
      title: "Live TLS Handshake, X.509 & CAA Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        host: { type: "string", description: "Public hostname or https:// URL (e.g. tlsguard.psyverse.fun)" },
        port: { type: "integer", description: "TLS port (default 443)" },
        sample: { type: "boolean", description: "Return calibrated live TLS failure sample without network I/O" },
      },
    },
  },
  {
    name: "generate_tls_fixtures",
    description:
      "Generate deterministic regression test fixtures for TLS/X.509 misconfigurations (Node/Python bypass, Nginx TLS 1.0 + RC4, Go InsecureSkipVerify, 1024-bit PEM, hardened TLS 1.3 mTLS).",
    annotations: {
      title: "TLS & X.509 Regression Fixtures",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        scenario: {
          type: "string",
          enum: [
            "all",
            "node_python_tls_bypass",
            "nginx_legacy_tls10_weak_cipher",
            "go_mtls_insecure_skip_verify",
            "weak_self_signed_pem_cert",
            "hardened_nginx_tls13_mtls",
          ],
          description: "Fixture scenario to generate (default all)",
        },
      },
    },
  },
  {
    name: "get_tlsguard_health",
    description: "Check TLSGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "TLSGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_tlsguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "generate_tls_fixtures") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/tls/fixtures",
        amountAtomic: PRICING.fixturesAtomic,
        description: "TLS & X.509 security regression fixtures",
        runner: async () => generateTlsFixtures({ scenario: args.scenario || "all" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_tls_host") {
      if (args.sample || !args.host) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleHostAudit(), null, 2) }],
        });
      }
      const v = validateHostAuditInput(args);
      if (!v.ok) {
        return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: v.error }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/tls/audit-host",
        amountAtomic: PRICING.auditHostAtomic,
        description: "Live TLS handshake, X.509, HSTS & CAA audit",
        runner: async () => auditLiveTlsHost({ host: v.hostname, port: v.port }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_tls_config") {
      if (args.sample || !args.content) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleConfigAudit("node_python_tls_bypass"), null, 2) }],
        });
      }
      const v = validateConfigAuditInput(args);
      if (!v.ok) {
        return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: v.error }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/tls/audit-config",
        amountAtomic: PRICING.auditConfigAtomic,
        description: "X.509 PEM & TLS/mTLS config audit",
        runner: async () => auditTlsConfig(args),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
