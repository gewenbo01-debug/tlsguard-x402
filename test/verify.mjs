import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditTlsConfig,
  generateTlsFixtures,
  getSampleConfigAudit,
  getSampleHostAudit,
  isPrivateOrReservedIp,
  normalizeTargetHost,
  STRONG_SAMPLE_PEM,
  validateConfigAuditInput,
  validateHostAuditInput,
} from "../src/tlsEngine.js";
import { handleMcpRequest, MCP_TOOLS } from "../src/mcp.js";
import { routeRequest } from "../src/router.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  evaluateTransferReceipt,
  signKitToken,
  verifyKitToken,
} from "../src/txVerifier.js";
import { TLSGUARD_GUIDES } from "../src/config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

// 1. Deterministic X.509 PEM & TLS config engine across all 5 fixtures
const fixturesRes = generateTlsFixtures({ scenario: "all" });
assert.equal(fixturesRes.count, 5);
for (const fx of fixturesRes.fixtures) {
  const res = auditTlsConfig(fx.input);
  assert.equal(res.verdict, fx.expectedVerdict, `Fixture ${fx.scenario} verdict mismatch`);
}

const nodeBypass = getSampleConfigAudit("node_python_tls_bypass");
assert.equal(nodeBypass.detectedFormat, "nodejs");
assert.equal(nodeBypass.verdict, "FAIL");
assert.ok(nodeBypass.findings.some((f) => f.ruleId === "NODE_TLS_REJECT_UNAUTHORIZED_ZERO"));
assert.ok(nodeBypass.findings.some((f) => f.ruleId === "NODE_REJECT_UNAUTHORIZED_FALSE"));
assert.ok(nodeBypass.findings.some((f) => f.ruleId === "PYTHON_VERIFY_FALSE"));

const nginxFail = getSampleConfigAudit("nginx_legacy_tls10_weak_cipher");
assert.equal(nginxFail.detectedFormat, "nginx");
assert.equal(nginxFail.verdict, "FAIL");
assert.ok(nginxFail.findings.some((f) => f.ruleId === "DEPRECATED_TLS_PROTOCOL"));
assert.ok(nginxFail.findings.some((f) => f.ruleId === "WEAK_CIPHER_SUITE"));
assert.ok(nginxFail.findings.some((f) => f.ruleId === "MTLS_NO_CLIENT_CA_VERIFY"));

const goFail = getSampleConfigAudit("go_mtls_insecure_skip_verify");
assert.equal(goFail.detectedFormat, "golang");
assert.equal(goFail.verdict, "FAIL");
assert.ok(goFail.findings.some((f) => f.ruleId === "GO_INSECURE_SKIP_VERIFY"));
assert.ok(goFail.findings.some((f) => f.ruleId === "EXPOSED_PRIVATE_KEY_BLOCK"));

const weakPem = getSampleConfigAudit("weak_self_signed_pem_cert");
assert.equal(weakPem.detectedFormat, "pem_cert");
assert.equal(weakPem.certificatesParsed, 1);
assert.equal(weakPem.verdict, "FAIL");
assert.ok(weakPem.findings.some((f) => f.ruleId === "X509_WEAK_RSA_KEY"));
assert.ok(weakPem.findings.some((f) => f.ruleId === "X509_MISSING_SAN"));

const strongPem = auditTlsConfig({ content: STRONG_SAMPLE_PEM, format: "pem_cert" });
assert.equal(strongPem.certificatesParsed, 1);
assert.ok(!strongPem.findings.some((f) => f.ruleId === "X509_WEAK_RSA_KEY"));
assert.ok(!strongPem.findings.some((f) => f.ruleId === "X509_MISSING_SAN"));

const cleanPass = getSampleConfigAudit("hardened_nginx_tls13_mtls");
assert.equal(cleanPass.verdict, "PASS");
assert.equal(cleanPass.riskScore, 0);

const hostSample = getSampleHostAudit();
assert.equal(hostSample.verdict, "FAIL");
assert.equal(hostSample.tls.protocol, "TLSv1.1");

// 2. SSRF & Input Validation Checks
assert.equal(validateConfigAuditInput({ content: "" }).ok, false);
assert.equal(validateHostAuditInput({ host: "localhost" }).ok, false);
assert.equal(validateHostAuditInput({ host: "127.0.0.1" }).ok, false);
assert.equal(validateHostAuditInput({ host: "169.254.169.254" }).ok, false);
assert.equal(validateHostAuditInput({ host: "10.0.0.5" }).ok, false);
assert.equal(validateHostAuditInput({ host: "metadata.google.internal" }).ok, false);
assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
assert.equal(isPrivateOrReservedIp("fe80::1"), true);
assert.equal(normalizeTargetHost("https://tlsguard.psyverse.fun/path").hostname, "tlsguard.psyverse.fun");

// 3. ZIP & 5-chain USDC/USDT verifier
const fullZip = buildZipBuffer();
assert.equal(fullZip.subarray(0, 2).toString("utf8"), "PK");
const sampleZip = buildSampleZipBuffer();
assert.equal(sampleZip.subarray(0, 2).toString("utf8"), "PK");

const tok = signKitToken({ txHash: "0x" + "d".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);

const baseOk = evaluateTransferReceipt({
  chainKey: "base",
  receipt: {
    status: "0x1",
    logs: [
      {
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x0000000000000000000000001111111111111111111111111111111111111111",
          "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
        ],
        data: "0x" + (19_000_000n).toString(16),
      },
    ],
  },
});
assert.equal(baseOk.ok, true);
assert.equal(baseOk.amountUsd, 19);

// 4. MCP Tools & Read-Only Annotations
const mcpList = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
assert.equal(mcpList.result.tools.length, MCP_TOOLS.length);
for (const tool of mcpList.result.tools) {
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.equal(tool.inputSchema.additionalProperties, false);
}
const mcpCall = await handleMcpRequest({
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "audit_tls_config", arguments: { sample: true } },
});
assert.ok(mcpCall.result.content[0].text.includes("NODE_TLS_REJECT_UNAUTHORIZED_ZERO"));

// 5. HTTP Router end-to-end checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/config",
    "/api/sample/host",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/report?scenario=node_python_tls_bypass",
    "/badge.svg?scenario=node_python_tls_bypass",
    `/guides/${TLSGUARD_GUIDES[0].slug}`,
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `Expected 200 for ${p}, got ${r.status}`);
    const rh = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(rh.status, 200, `Expected HEAD 200 for ${p}, got ${rh.status}`);
  }

  for (const paidPath of ["/api/tls/audit-config", "/api/tls/audit-host", "/api/tls/fixtures"]) {
    const r = await fetch(`${base}${paidPath}`, { method: paidPath.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `Expected 402 on ${paidPath}`);
    assert.ok(r.headers.get("payment-required"), `Missing PAYMENT-REQUIRED on ${paidPath}`);
  }

  // Preview SSRF check returns 400
  const ssrfRes = await fetch(`${base}/api/preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "host", host: "169.254.169.254" }),
  });
  assert.equal(ssrfRes.status, 400);

  const dlRes = await fetch(`${base}/api/download-kit?token=${encodeURIComponent(tok)}`);
  assert.equal(dlRes.status, 200);
  const dlBuf = Buffer.from(await dlRes.arrayBuffer());
  assert.equal(dlBuf.subarray(0, 2).toString("utf8"), "PK");

  // 6. CLI stdio MCP + sample audit check
  const cliStdio = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
    cwd: ROOT_DIR,
    input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  assert.equal(cliStdio.status, 0);
  assert.ok(cliStdio.stdout.includes("audit_tls_config"));

  const cliSample = spawnSync("node", ["bin/cli.mjs", "--audit", "--sample"], {
    cwd: ROOT_DIR,
    encoding: "utf8",
  });
  assert.equal(cliSample.status, 0);
  assert.ok(cliSample.stdout.includes("node_python_tls_bypass"));

  console.log("ALL TLSGUARD X402 TESTS PASSED");
} finally {
  server.close();
}
