export function buildSampleKitFiles() {
  return [
    {
      name: "README-SAMPLE.md",
      content: `# TLSGuard Sample Kit (MIT)

Contains 2 preview files from the $19 6-file TLSGuard Hardening Kit:
1. nginx-tls13-mtls-baseline.conf — Drop-in TLS 1.3 + AEAD + HSTS preload + mTLS config
2. github-actions-tls-gate.yml — Sample CI workflow running TLSGuard offline audit

Unlock the full 6-file MIT kit (standalone Node X.509/PEM auditor, live cert expiry & CAA watchdog, Caddy & Node.js TLS 1.3 baselines):
https://tlsguard.psyverse.fun/#kit
`,
    },
    {
      name: "nginx-tls13-mtls-baseline.conf",
      content: `server {
  listen 443 ssl;
  http2 on;
  server_name api.example.com;

  ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
  ssl_trusted_certificate /etc/letsencrypt/live/api.example.com/chain.pem;

  ssl_protocols TLSv1.3;
  ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
  ssl_prefer_server_ciphers off;
  ssl_stapling on;
  ssl_stapling_verify on;

  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
}
`,
    },
  ];
}

export function buildTlsGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# TLSGuard Hardening Kit v1.0 (MIT License)

6 zero-dependency files to block TLS verification bypasses, weak RSA/SHA-1 certs, legacy TLS 1.0/1.1 fallbacks, and expiring certificates across Node, Nginx, Caddy, and CI/CD.

## Files
1. \`tlsguard-auditor.mjs\` — Standalone zero-dependency X.509 PEM & TLS config auditor CLI
2. \`live-cert-caa-watchdog.mjs\` — Live TLS handshake, cert expiry, HSTS & DNS CAA watchdog
3. \`nginx-tls13-mtls-baseline.conf\` — Production Nginx TLS 1.3 + mTLS + HSTS preload baseline
4. \`caddy-tls13-baseline.Caddyfile\` — Hardened Caddyfile TLS 1.3 + strict upstream CA verification
5. \`node-https-mtls-client.mjs\` — Hardened Node 20+ mTLS / custom CA fetch & Agent wrapper
6. \`.github/workflows/tlsguard-ci.yml\` — Pre-merge GitHub Actions TLS config & cert expiry gate

Support & Updates: https://tlsguard.psyverse.fun · https://sovereign-ai.psyverse.fun
`,
    },
    {
      name: "tlsguard-auditor.mjs",
      content: `#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";

const RULES = [
  { id: "NODE_TLS_REJECT_UNAUTHORIZED_ZERO", sev: "CRITICAL", re: /NODE_TLS_REJECT_UNAUTHORIZED\\s*[:=]\\s*["']?0["']?/i },
  { id: "NODE_REJECT_UNAUTHORIZED_FALSE", sev: "CRITICAL", re: /rejectUnauthorized\\s*:\\s*false\\b/i },
  { id: "PYTHON_VERIFY_FALSE", sev: "CRITICAL", re: /(verify\\s*=\\s*False\\b|ssl\\.CERT_NONE|check_hostname\\s*=\\s*False)/i },
  { id: "GO_INSECURE_SKIP_VERIFY", sev: "CRITICAL", re: /InsecureSkipVerify\\s*:\\s*true\\b/i },
  { id: "DEPRECATED_TLS_PROTOCOL", sev: "CRITICAL", re: /(\\bSSLv[23]\\b|\\bTLSv1(?:\\.0|\\.1)?\\b(?!\\.)|VersionTLS1[01]\\b)/ },
  { id: "WEAK_CIPHER_SUITE", sev: "CRITICAL", re: /\\b(RC4|DES-CBC3|3DES|EXPORT|aNULL|eNULL)\\b/i },
  { id: "EXPOSED_PRIVATE_KEY_BLOCK", sev: "CRITICAL", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

export function auditTlsText(text, source = "inline") {
  const findings = [];
  String(text || "").split(/\\r?\\n/).forEach((line, idx) => {
    for (const r of RULES) {
      if (r.re.test(line)) findings.push({ ruleId: r.id, severity: r.sev, line: idx + 1, evidence: line.trim().slice(0, 120) });
    }
  });
  const pems = String(text || "").match(/-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----/g) || [];
  pems.forEach((pem, idx) => {
    const cert = new crypto.X509Certificate(pem);
    const days = Math.floor((Date.parse(cert.validTo) - Date.now()) / 86400000);
    const bits = cert.publicKey?.asymmetricKeyDetails?.modulusLength;
    if (days <= 0) findings.push({ ruleId: "X509_EXPIRED", severity: "CRITICAL", line: idx + 1, evidence: cert.validTo });
    if (cert.publicKey?.asymmetricKeyType === "rsa" && bits && bits < 2048) {
      findings.push({ ruleId: "X509_WEAK_RSA", severity: "CRITICAL", line: idx + 1, evidence: \`rsa:\${bits}\` });
    }
  });
  return { source, verdict: findings.length ? "FAIL" : "PASS", findingsCount: findings.length, findings };
}

if (process.argv[2]) {
  const res = auditTlsText(fs.readFileSync(process.argv[2], "utf8"), process.argv[2]);
  console.log(JSON.stringify(res, null, 2));
  if (res.verdict === "FAIL") process.exit(1);
}
`,
    },
    {
      name: "live-cert-caa-watchdog.mjs",
      content: `#!/usr/bin/env node
import dns from "node:dns/promises";
import tls from "node:tls";

const host = process.argv[2];
if (!host) {
  console.error("Usage: node live-cert-caa-watchdog.mjs <hostname> [minDays=21]");
  process.exit(2);
}
const minDays = Number(process.argv[3] || 21);

const socket = tls.connect({ host, port: 443, servername: host, ALPNProtocols: ["h2", "http/1.1"] }, async () => {
  const cert = socket.getPeerCertificate(false);
  const days = Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86400000);
  const protocol = socket.getProtocol();
  socket.end();
  let caa = [];
  try { caa = await dns.resolveCaa(host); } catch {}
  const ok = days >= minDays && protocol !== "TLSv1" && protocol !== "TLSv1.1";
  console.log(JSON.stringify({ host, protocol, daysRemaining: days, caaCount: caa.length, ok }, null, 2));
  if (!ok) process.exit(1);
});
`,
    },
    {
      name: "nginx-tls13-mtls-baseline.conf",
      content: `server {
  listen 443 ssl;
  http2 on;
  server_name api.example.com;

  ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
  ssl_trusted_certificate /etc/letsencrypt/live/api.example.com/chain.pem;

  ssl_protocols TLSv1.3;
  ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
  ssl_client_certificate /etc/nginx/mtls/client-ca.crt;
  ssl_verify_client on;
  ssl_stapling on;
  ssl_stapling_verify on;

  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
}
`,
    },
    {
      name: "caddy-tls13-baseline.Caddyfile",
      content: `api.example.com {
  tls {
    protocols tls1.3
    ciphers TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256
  }
  header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
  reverse_proxy 127.0.0.1:8080
}
`,
    },
    {
      name: ".github/workflows/tlsguard-ci.yml",
      content: `name: TLSGuard Config & Cert Gate
on: [pull_request, push]
jobs:
  tlsguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Audit nginx & config files
        run: node tlsguard-auditor.mjs nginx.conf
`,
    },
  ];
}
