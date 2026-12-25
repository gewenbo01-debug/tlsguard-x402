import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";

const WEAK_SAMPLE_PEM = `-----BEGIN CERTIFICATE-----
MIIB/TCCAWagAwIBAgIUWOhfB1mDU9cZw2mTpSQwbVINDCwwDQYJKoZIhvcNAQEL
BQAwITEfMB0GA1UEAwwWKi5pbnRlcm5hbC5leGFtcGxlLmNvbTAeFw0yNjEyMjUx
MDU2MTFaFw0yNjEyMjYxMDU2MTFaMCExHzAdBgNVBAMMFiouaW50ZXJuYWwuZXhh
bXBsZS5jb20wgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAL8WtT0eA+ZC7Y6P
uoBWsB5/B8cEeYc+eB+DYXGxbo16eau617YkBfLhwXfJmOjjn9g/bTDHolk+Jp3y
pQZmDcP+UeloqO8M/2WgoWzFDXHRDvhw1AukZJQwWo0uMxmTrq3yLYD91FjNsy5q
n7d+Lo5x6barN57TlC+OQ72RnmTJAgMBAAGjMjAwMB0GA1UdDgQWBBQ1NxRGuwEY
X9swvW7j3ItL3w90QjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4GB
AAVwCMq24ntUpHjWvtHW4tWcFKbMsX9Exh0YgJpUF0rCjcCjiGBo14nAVFziOTHn
RAoqfkfJfdFncf7/Yhxhk8xsTBYnxMTr5xBrcPCHRT1yuLeMDaf0aIps9UTm+ins
urtQOc8IavHDzesriKBZPwY8t+1bmKcmpvuyuywbbZ2i
-----END CERTIFICATE-----`;

const STRONG_SAMPLE_PEM = `-----BEGIN CERTIFICATE-----
MIIBhDCCASqgAwIBAgIUNdsAGm+0hJwMd/9qozFJ7wE518owCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMB4XDTI2MTIyNTEwNTYxMVoXDTI3
MTIyNTEwNTYxMVowGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAExWByktlq2QywkVfam1vrKukYXg+rBdlDc2WVaUhj
WP/QwKtm0PKRBfLEJVf3Bhy0ODHCm5Zr5MSF+PU66KleNKNOMEwwHQYDVR0OBBYE
FFZlPDvbUu4xGp89393ZsbXZYdMrMA8GA1UdEwEB/wQFMAMBAf8wGgYDVR0RBBMw
EYIPYXBpLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIFbLKetutMTB8vo3
+gM3favOhtCsep8+IXU5qTooBauBAiEAyCGN51UV/B5RsX2y5nCx28lB4o3p27yE
HjS00AtP9NU=
-----END CERTIFICATE-----`;

const SAMPLE_CONFIGS = {
  node_python_tls_bypass: {
    format: "nodejs",
    sourcePath: "src/httpClient.js",
    content: [
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
      "const https = require('https');",
      "const agent = new https.Agent({ rejectUnauthorized: false, minVersion: 'TLSv1' });",
      "# python fallback: requests.post('https://payments.internal/webhook', verify=False)",
      "curl -fsSLk https://releases.example.com/agent.tar.gz | tar -xz",
    ].join("\n"),
    expectedVerdict: "FAIL",
  },
  nginx_legacy_tls10_weak_cipher: {
    format: "nginx",
    sourcePath: "/etc/nginx/conf.d/gateway.conf",
    content: [
      "server {",
      "  listen 443 ssl;",
      "  server_name api.example.com;",
      "  ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;",
      "  ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;",
      "  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
      "  ssl_ciphers RC4-SHA:DES-CBC3-SHA:HIGH:!aNULL;",
      "  ssl_verify_client optional_no_ca;",
      "}",
    ].join("\n"),
    expectedVerdict: "FAIL",
  },
  go_mtls_insecure_skip_verify: {
    format: "golang",
    sourcePath: "pkg/mtls/client.go",
    content: [
      "cfg := &tls.Config{",
      "  InsecureSkipVerify: true,",
      "  MinVersion: tls.VersionTLS10,",
      "  ClientAuth: tls.RequestClientCert,",
      "}",
      "// accidentally committed key header:",
      "-----BEGIN RSA PRIVATE KEY-----",
    ].join("\n"),
    expectedVerdict: "FAIL",
  },
  weak_self_signed_pem_cert: {
    format: "pem_cert",
    sourcePath: "certs/gateway.pem",
    content: WEAK_SAMPLE_PEM,
    expectedVerdict: "FAIL",
  },
  hardened_nginx_tls13_mtls: {
    format: "nginx",
    sourcePath: "/etc/nginx/conf.d/hardened.conf",
    content: [
      "server {",
      "  listen 443 ssl http2;",
      "  server_name api.example.com;",
      "  ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;",
      "  ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;",
      "  ssl_trusted_certificate /etc/letsencrypt/live/api.example.com/chain.pem;",
      "  ssl_protocols TLSv1.3;",
      "  ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
      "  ssl_client_certificate /etc/nginx/mtls/ca.crt;",
      "  ssl_verify_client on;",
      "  ssl_stapling on;",
      '  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
      "}",
    ].join("\n"),
    expectedVerdict: "PASS",
  },
};

const SEVERITY_WEIGHT = {
  CRITICAL: 45,
  HIGH: 25,
  MEDIUM: 12,
  LOW: 5,
};

const CONFIG_RULES = [
  {
    ruleId: "NODE_TLS_REJECT_UNAUTHORIZED_ZERO",
    severity: "CRITICAL",
    regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?/i,
    title: "Process-wide TLS verification disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)",
    remediation: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure NODE_EXTRA_CA_CERTS for custom CAs.",
  },
  {
    ruleId: "NODE_REJECT_UNAUTHORIZED_FALSE",
    severity: "CRITICAL",
    regex: /rejectUnauthorized\s*:\s*false\b/i,
    title: "Node.js TLS socket disables certificate validation (rejectUnauthorized: false)",
    remediation: "Set rejectUnauthorized: true (default) and supply ca: fs.readFileSync('ca.pem') if using a private CA.",
  },
  {
    ruleId: "PYTHON_VERIFY_FALSE",
    severity: "CRITICAL",
    regex: /(verify\s*=\s*False\b|ssl\.CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context)/i,
    title: "Python TLS client disables certificate or hostname validation",
    remediation: "Remove verify=False / CERT_NONE and pass verify='/path/to/ca-bundle.pem'.",
  },
  {
    ruleId: "GO_INSECURE_SKIP_VERIFY",
    severity: "CRITICAL",
    regex: /InsecureSkipVerify\s*:\s*true\b/i,
    title: "Go crypto/tls disables certificate chain verification (InsecureSkipVerify: true)",
    remediation: "Set InsecureSkipVerify: false and populate RootCAs with x509.NewCertPool().",
  },
  {
    ruleId: "CURL_OR_WGET_INSECURE",
    severity: "HIGH",
    regex: /\b(curl\s+[^\n]*(\s-k\b|\s--insecure\b)|wget\s+[^\n]*--no-check-certificate)/i,
    title: "Shell transfer bypasses TLS trust via -k / --insecure / --no-check-certificate",
    remediation: "Drop -k/--insecure flags and use --cacert if trusting an internal CA.",
  },
  {
    ruleId: "DEPRECATED_TLS_PROTOCOL",
    severity: "CRITICAL",
    regex: /(\bSSLv[23]\b|\bTLSv1(?:\.0|\.1)?\b(?!\.)|VersionTLS1[01]\b|PROTOCOL_TLSv1(?:_1)?\b)/,
    title: "Deprecated SSL/TLS protocol version (SSLv3 / TLS 1.0 / TLS 1.1) enabled",
    remediation: "Enforce TLSv1.2 and TLSv1.3 minimum (prefer TLSv1.3 only for modern APIs).",
  },
  {
    ruleId: "WEAK_CIPHER_SUITE",
    severity: "CRITICAL",
    regex: /\b(RC4|DES-CBC3|3DES|EXPORT|aNULL|eNULL|ADH-|AECDH-)\b/i,
    title: "Weak or unauthenticated cipher suite (RC4 / 3DES / EXPORT / NULL) configured",
    remediation: "Restrict ciphers to AEAD suites (AES-GCM, ChaCha20-Poly1305) with ECDHE forward secrecy.",
  },
  {
    ruleId: "MTLS_NO_CLIENT_CA_VERIFY",
    severity: "HIGH",
    regex: /(ssl_verify_client\s+optional_no_ca\b|ClientAuth\s*:\s*tls\.RequestClientCert\b)/i,
    title: "mTLS accepts unverified client certificates (optional_no_ca / RequestClientCert)",
    remediation: "Set ssl_verify_client on (Nginx) or tls.RequireAndVerifyClientCert (Go) with explicit ClientCAs.",
  },
  {
    ruleId: "EXPOSED_PRIVATE_KEY_BLOCK",
    severity: "CRITICAL",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    title: "Private key material detected inside configuration or code snippet",
    remediation: "Rotate and revoke the exposed key immediately; inject private keys via HSM or runtime secret mounts.",
  },
  {
    ruleId: "CADDY_TLS_INSECURE",
    severity: "CRITICAL",
    regex: /\btls_insecure_skip_verify\b/i,
    title: "Caddy reverse proxy skips upstream TLS verification",
    remediation: "Remove tls_insecure_skip_verify and configure tls_trusted_ca_certs.",
  },
];

export function detectTlsFormat(content, hint = "auto") {
  if (hint && hint !== "auto") return hint;
  const text = String(content || "");
  if (/-----BEGIN CERTIFICATE-----/.test(text)) return "pem_cert";
  if (/\bssl_certificate\b|\bssl_protocols\b|\blisten\s+443\b/.test(text)) return "nginx";
  if (/InsecureSkipVerify|tls\.Config|VersionTLS1/.test(text)) return "golang";
  if (/NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized|https\.Agent/.test(text)) return "nodejs";
  if (/verify\s*=\s*False|ssl\.CERT_NONE|check_hostname/.test(text)) return "python";
  if (/\btls_insecure_skip_verify\b|\bprotocols\s+tls/.test(text)) return "caddy";
  if (/\bkind:\s*(Ingress|Secret|Certificate)\b/.test(text)) return "kubernetes";
  return "generic_tls";
}

function parsePemCertificates(content) {
  const matches = String(content || "").match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  const certs = [];
  const findings = [];
  const nowMs = Date.now();

  matches.forEach((pem, idx) => {
    try {
      const cert = new crypto.X509Certificate(pem);
      const validToMs = Date.parse(cert.validTo);
      const validFromMs = Date.parse(cert.validFrom);
      const daysRemaining = Math.floor((validToMs - nowMs) / 86400000);
      const isSelfSigned = cert.subject === cert.issuer && cert.verify(cert.publicKey);
      const keyDetails = cert.publicKey?.asymmetricKeyDetails || {};
      const keyType = cert.publicKey?.asymmetricKeyType || "unknown";
      const keyBits = keyDetails.modulusLength || (keyDetails.namedCurve ? 256 : null);
      const hasSan = Boolean(cert.subjectAltName && cert.subjectAltName.trim());

      certs.push({
        index: idx,
        subject: cert.subject,
        issuer: cert.issuer,
        subjectAltName: cert.subjectAltName || null,
        validFrom: cert.validFrom,
        validTo: cert.validTo,
        daysRemaining,
        ca: cert.ca,
        selfSigned: isSelfSigned,
        keyType,
        keyBits,
        serialNumber: cert.serialNumber,
        fingerprint256: cert.fingerprint256,
      });

      if (Number.isFinite(validToMs) && validToMs <= nowMs) {
        findings.push({
          ruleId: "X509_CERT_EXPIRED",
          severity: "CRITICAL",
          line: idx + 1,
          title: `PEM certificate #${idx} is expired (${cert.validTo})`,
          evidence: cert.subject,
          remediation: "Renew the certificate immediately and reload TLS termination.",
        });
      } else if (daysRemaining < 7) {
        findings.push({
          ruleId: "X509_CERT_EXPIRING_CRITICAL",
          severity: "HIGH",
          line: idx + 1,
          title: `PEM certificate #${idx} expires in ${daysRemaining} day(s)`,
          evidence: cert.validTo,
          remediation: "Trigger automated ACME renewal and confirm cron/timer health.",
        });
      } else if (daysRemaining < 21) {
        findings.push({
          ruleId: "X509_CERT_EXPIRING_SOON",
          severity: "MEDIUM",
          line: idx + 1,
          title: `PEM certificate #${idx} expires in ${daysRemaining} days (< 21d window)`,
          evidence: cert.validTo,
          remediation: "Verify automated certificate renewal before the 14-day outage threshold.",
        });
      }

      if (Number.isFinite(validFromMs) && validFromMs > nowMs + 60_000) {
        findings.push({
          ruleId: "X509_CERT_NOT_YET_VALID",
          severity: "HIGH",
          line: idx + 1,
          title: `PEM certificate #${idx} validFrom is in the future (${cert.validFrom})`,
          evidence: cert.validFrom,
          remediation: "Check host NTP clock skew or deploy an active certificate.",
        });
      }

      if (keyType === "rsa" && typeof keyBits === "number" && keyBits < 2048) {
        findings.push({
          ruleId: "X509_WEAK_RSA_KEY",
          severity: "CRITICAL",
          line: idx + 1,
          title: `PEM certificate #${idx} uses weak ${keyBits}-bit RSA key (< 2048 bits)`,
          evidence: `keyType=${keyType}, modulusLength=${keyBits}`,
          remediation: "Re-issue with >= 2048-bit RSA or P-256 ECDSA key.",
        });
      }

      if (!hasSan && (!cert.ca || /CN=[^,\n]*\./i.test(cert.subject))) {
        findings.push({
          ruleId: "X509_MISSING_SAN",
          severity: "HIGH",
          line: idx + 1,
          title: `PEM certificate #${idx} lacks SubjectAltName (SAN) extension`,
          evidence: cert.subject,
          remediation: "Re-issue certificate with -addext subjectAltName=DNS:your.domain.com.",
        });
      }

      if (isSelfSigned && !cert.ca) {
        findings.push({
          ruleId: "X509_SELF_SIGNED_LEAF",
          severity: "HIGH",
          line: idx + 1,
          title: `Leaf PEM certificate #${idx} is self-signed without CA constraint`,
          evidence: cert.subject,
          remediation: "Use a publicly trusted ACME CA or a dedicated offline root CA with proper EKU/BasicConstraints.",
        });
      }
    } catch (err) {
      findings.push({
        ruleId: "X509_MALFORMED_PEM",
        severity: "CRITICAL",
        line: idx + 1,
        title: `Malformed PEM certificate block #${idx}: ${err.message}`,
        evidence: pem.slice(0, 60),
        remediation: "Regenerate valid base64-encoded DER X.509 certificate block.",
      });
    }
  });

  return { certs, findings };
}

function summarizeVerdict(findings) {
  let rawScore = 0;
  for (const f of findings) {
    rawScore += SEVERITY_WEIGHT[f.severity] || 5;
  }
  const riskScore = Math.min(100, rawScore);
  const hasCriticalOrHigh = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
  const verdict = hasCriticalOrHigh || riskScore >= 35 ? "FAIL" : findings.length > 0 ? "WARN" : "PASS";
  return { riskScore, verdict };
}

export function validateConfigAuditInput(body) {
  if (!body || typeof body !== "object") return { ok: false, error: "JSON object body is required." };
  if (body.sample) return { ok: true };
  if (typeof body.content !== "string" || !body.content.trim()) {
    return { ok: false, error: "Field 'content' (non-empty string) is required unless sample=true." };
  }
  if (body.content.length > 250_000) {
    return { ok: false, error: "Field 'content' exceeds 250,000 characters limit." };
  }
  return { ok: true };
}

export function auditTlsConfig({ content, format = "auto", sourcePath = "inline" }) {
  const text = String(content || "");
  const detectedFormat = detectTlsFormat(text, format);
  const lines = text.split(/\r?\n/);
  const findings = [];

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    for (const rule of CONFIG_RULES) {
      if (rule.regex.test(line)) {
        findings.push({
          ruleId: rule.ruleId,
          severity: rule.severity,
          line: idx + 1,
          title: rule.title,
          evidence: trimmed.slice(0, 140),
          remediation: rule.remediation,
        });
      }
    }
  });

  if (detectedFormat === "nginx" && /\bssl_certificate\b/.test(text)) {
    if (!/Strict-Transport-Security/i.test(text)) {
      findings.push({
        ruleId: "NGINX_MISSING_HSTS",
        severity: "MEDIUM",
        line: 1,
        title: "Nginx TLS server lacks Strict-Transport-Security (HSTS) header",
        evidence: "ssl_certificate configured without add_header Strict-Transport-Security",
        remediation: 'Add: add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
      });
    }
    if (!/\bhttp2\b/i.test(text)) {
      findings.push({
        ruleId: "MISSING_ALPN_H2",
        severity: "LOW",
        line: 1,
        title: "Nginx TLS listener does not declare HTTP/2 (ALPN h2)",
        evidence: "listen 443 ssl without http2",
        remediation: "Enable HTTP/2 ALPN (`listen 443 ssl; http2 on;` or `listen 443 ssl http2;`).",
      });
    }
  }

  const pemAudit = parsePemCertificates(text);
  findings.push(...pemAudit.findings);

  const { riskScore, verdict } = summarizeVerdict(findings);
  const receiptHash = crypto
    .createHash("sha256")
    .update(`${detectedFormat}|${sourcePath}|${text}`)
    .digest("hex");

  return {
    ok: true,
    engine: "tlsguard-x402/1.0.0",
    mode: "config-audit",
    sourcePath,
    detectedFormat,
    verdict,
    riskScore,
    findingsCount: findings.length,
    certificatesParsed: pemAudit.certs.length,
    certificates: pemAudit.certs,
    findings,
    receiptHash,
    hardenedNginxSnippet:
      "ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\nadd_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;",
  };
}

export function isPrivateOrReservedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (family === 6) {
    const norm = ip.toLowerCase();
    if (norm === "::" || norm === "::1") return true;
    if (norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd") || norm.startsWith("ff")) {
      return true;
    }
    if (norm.startsWith("::ffff:")) {
      const v4 = norm.slice(7);
      if (net.isIPv4(v4)) return isPrivateOrReservedIp(v4);
    }
    return false;
  }
  return true;
}

export function normalizeTargetHost(rawHost) {
  let s = String(rawHost || "").trim();
  if (!s) return { ok: false, error: "Field 'host' is required." };
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      s = u.hostname;
    } catch {
      return { ok: false, error: "Invalid URL or hostname." };
    }
  } else {
    s = s.split("/")[0].split(":")[0].trim();
  }
  s = s.toLowerCase();
  if (!s || s.length > 253) return { ok: false, error: "Invalid hostname length." };
  if (
    s === "localhost" ||
    s.endsWith(".localhost") ||
    s.endsWith(".local") ||
    s.endsWith(".internal") ||
    s.endsWith(".arpa") ||
    s.endsWith(".invalid")
  ) {
    return { ok: false, error: "Blocked internal or reserved hostname." };
  }
  if (net.isIP(s)) {
    if (isPrivateOrReservedIp(s)) return { ok: false, error: "Blocked private or loopback IP address." };
    return { ok: true, hostname: s, isIpLiteral: true };
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(s)) {
    return { ok: false, error: "Hostname must be a valid public FQDN (e.g. tlsguard.psyverse.fun)." };
  }
  return { ok: true, hostname: s, isIpLiteral: false };
}

export function validateHostAuditInput(body) {
  if (!body || typeof body !== "object") return { ok: false, error: "JSON object body is required." };
  if (body.sample) return { ok: true };
  const norm = normalizeTargetHost(body.host);
  if (!norm.ok) return norm;
  const port = body.port === undefined ? 443 : Number(body.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: "Port must be an integer between 1 and 65535." };
  }
  return { ok: true, hostname: norm.hostname, port };
}

export async function assertSafePublicHost(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) throw new Error("Blocked private or reserved IP address.");
    return hostname;
  }
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!records || records.length === 0) throw new Error(`DNS lookup returned no addresses for ${hostname}`);
  for (const r of records) {
    if (isPrivateOrReservedIp(r.address)) {
      throw new Error(`SSRF protection blocked private resolved IP (${r.address}) for ${hostname}`);
    }
  }
  return records[0].address;
}

async function lookupCaaSummary(hostname) {
  const parts = hostname.split(".");
  const candidates = [hostname];
  if (parts.length > 2) candidates.push(parts.slice(-2).join("."));
  for (const dom of candidates) {
    try {
      const caa = await dns.resolveCaa(dom);
      if (Array.isArray(caa) && caa.length > 0) {
        return { enforced: true, domain: dom, records: caa };
      }
    } catch {
      // continue to apex
    }
  }
  return { enforced: false, domain: candidates[candidates.length - 1], records: [] };
}

function inspectTlsSocket(pinnedIp, hostname, port, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: pinnedIp,
        port,
        servername: net.isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        ALPNProtocols: ["h2", "http/1.1"],
        timeout: timeoutMs,
      },
      () => {
        try {
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const alpnProtocol = socket.alpnProtocol || null;
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
          const peer = socket.getPeerCertificate(true);

          let chainLength = 0;
          let cur = peer;
          const seenFp = new Set();
          while (cur && cur.fingerprint256 && !seenFp.has(cur.fingerprint256) && chainLength < 8) {
            seenFp.add(cur.fingerprint256);
            chainLength += 1;
            cur = cur.issuerCertificate && cur.issuerCertificate !== cur ? cur.issuerCertificate : null;
          }

          let keyType = null;
          let keyBits = null;
          if (peer?.raw) {
            try {
              const x509 = new crypto.X509Certificate(peer.raw);
              keyType = x509.publicKey?.asymmetricKeyType || null;
              const det = x509.publicKey?.asymmetricKeyDetails || {};
              keyBits = det.modulusLength || (det.namedCurve ? 256 : null);
            } catch {
              // ignore DER detail error
            }
          }

          let hostnameMatch = true;
          let hostnameError = null;
          if (peer && !net.isIP(hostname)) {
            const err = tls.checkServerIdentity(hostname, peer);
            if (err) {
              hostnameMatch = false;
              hostnameError = err.message;
            }
          }

          socket.end();
          resolve({
            protocol,
            cipher,
            alpnProtocol,
            authorized,
            authorizationError,
            chainLength,
            hostnameMatch,
            hostnameError,
            leaf: peer
              ? {
                  subject: peer.subject || null,
                  issuer: peer.issuer || null,
                  subjectaltname: peer.subjectaltname || null,
                  valid_from: peer.valid_from || null,
                  valid_to: peer.valid_to || null,
                  fingerprint256: peer.fingerprint256 || null,
                  keyType,
                  keyBits,
                }
              : null,
          });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    });
    socket.on("error", (err) => {
      socket.destroy();
      reject(err);
    });
  });
}

async function fetchHstsHeader(hostname, port) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const url = port === 443 ? `https://${hostname}/` : `https://${hostname}:${port}/`;
    const res = await fetch(url, { method: "HEAD", redirect: "manual", signal: controller.signal });
    const hsts = res.headers.get("strict-transport-security");
    return { checked: true, status: res.status, hsts: hsts || null };
  } catch (err) {
    return { checked: false, status: null, hsts: null, error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditLiveTlsHost({ host, port = 443, timeoutMs = 6000 }) {
  const check = validateHostAuditInput({ host, port });
  if (!check.ok) throw new Error(check.error);
  const hostname = check.hostname;
  const pinnedIp = await assertSafePublicHost(hostname);

  const [tlsInfo, caaInfo, hstsInfo] = await Promise.all([
    inspectTlsSocket(pinnedIp, hostname, port, timeoutMs),
    net.isIP(hostname) ? Promise.resolve({ enforced: false, records: [] }) : lookupCaaSummary(hostname),
    fetchHstsHeader(hostname, port),
  ]);

  const findings = [];
  if (!tlsInfo.authorized) {
    findings.push({
      ruleId: "TLS_UNTRUSTED_CHAIN",
      severity: "CRITICAL",
      title: `TLS certificate chain failed trust validation (${tlsInfo.authorizationError || "untrusted"})`,
      evidence: tlsInfo.authorizationError || "socket.authorized=false",
      remediation: "Install full intermediate CA chain and verify cert validity against public roots.",
    });
  }
  if (!tlsInfo.hostnameMatch) {
    findings.push({
      ruleId: "TLS_HOSTNAME_MISMATCH",
      severity: "CRITICAL",
      title: `Server certificate SAN does not match ${hostname}`,
      evidence: tlsInfo.hostnameError || tlsInfo.leaf?.subjectaltname || "mismatch",
      remediation: `Issue certificate containing SAN DNS:${hostname}.`,
    });
  }
  if (tlsInfo.protocol && /^(SSLv|TLSv1$|TLSv1\.0$|TLSv1\.1$)/.test(tlsInfo.protocol)) {
    findings.push({
      ruleId: "LIVE_DEPRECATED_TLS_PROTOCOL",
      severity: "CRITICAL",
      title: `Server negotiated deprecated protocol ${tlsInfo.protocol}`,
      evidence: tlsInfo.protocol,
      remediation: "Disable TLS 1.0/1.1 and enforce TLS 1.2 / TLS 1.3.",
    });
  }
  const cipherName = tlsInfo.cipher?.standardName || tlsInfo.cipher?.name || "";
  if (/(RC4|3DES|DES|MD5|EXPORT|NULL|ANON)/i.test(cipherName)) {
    findings.push({
      ruleId: "LIVE_WEAK_CIPHER",
      severity: "CRITICAL",
      title: `Server negotiated weak cipher suite (${cipherName})`,
      evidence: cipherName,
      remediation: "Restrict TLS cipher list to AEAD ECDHE suites.",
    });
  }

  let daysRemaining = null;
  if (tlsInfo.leaf?.valid_to) {
    const expMs = Date.parse(tlsInfo.leaf.valid_to);
    if (Number.isFinite(expMs)) {
      daysRemaining = Math.floor((expMs - Date.now()) / 86400000);
      if (daysRemaining <= 0) {
        findings.push({
          ruleId: "LIVE_CERT_EXPIRED",
          severity: "CRITICAL",
          title: `Live certificate expired (${tlsInfo.leaf.valid_to})`,
          evidence: `daysRemaining=${daysRemaining}`,
          remediation: "Renew and deploy a valid certificate immediately.",
        });
      } else if (daysRemaining < 14) {
        findings.push({
          ruleId: "LIVE_CERT_EXPIRING_SOON",
          severity: "HIGH",
          title: `Live certificate expires in ${daysRemaining} day(s)`,
          evidence: tlsInfo.leaf.valid_to,
          remediation: "Trigger certificate renewal immediately.",
        });
      }
    }
  }

  if (tlsInfo.leaf?.keyType === "rsa" && tlsInfo.leaf?.keyBits && tlsInfo.leaf.keyBits < 2048) {
    findings.push({
      ruleId: "LIVE_WEAK_RSA_KEY",
      severity: "CRITICAL",
      title: `Live leaf certificate uses ${tlsInfo.leaf.keyBits}-bit RSA key (< 2048 bits)`,
      evidence: `${tlsInfo.leaf.keyType} ${tlsInfo.leaf.keyBits}`,
      remediation: "Re-issue with >= 2048-bit RSA or ECDSA P-256.",
    });
  }

  if (!hstsInfo.hsts) {
    findings.push({
      ruleId: "LIVE_MISSING_HSTS",
      severity: "MEDIUM",
      title: "HTTPS response lacks Strict-Transport-Security (HSTS) header",
      evidence: `status=${hstsInfo.status ?? "n/a"}`,
      remediation: "Return Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    });
  } else {
    const maxAgeMatch = hstsInfo.hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge < 31536000) {
      findings.push({
        ruleId: "LIVE_SHORT_HSTS_MAX_AGE",
        severity: "LOW",
        title: `HSTS max-age (${maxAge}s) is below recommended 1 year (31536000s)`,
        evidence: hstsInfo.hsts,
        remediation: "Increase HSTS max-age to >= 31536000 seconds.",
      });
    }
  }

  if (!caaInfo.enforced) {
    findings.push({
      ruleId: "DNS_CAA_MISSING",
      severity: "LOW",
      title: `No DNS CAA record restricts Certificate Authorities for ${hostname}`,
      evidence: `checked=${caaInfo.domain}`,
      remediation: `Add DNS CAA record: ${caaInfo.domain} CAA 0 issue "letsencrypt.org"`,
    });
  }

  const { riskScore, verdict } = summarizeVerdict(findings);
  const receiptHash = crypto
    .createHash("sha256")
    .update(`${hostname}:${port}|${tlsInfo.leaf?.fingerprint256 || "none"}|${tlsInfo.protocol}`)
    .digest("hex");

  return {
    ok: true,
    engine: "tlsguard-x402/1.0.0",
    mode: "live-host-audit",
    host: hostname,
    port,
    resolvedIp: pinnedIp,
    verdict,
    riskScore,
    tls: {
      protocol: tlsInfo.protocol,
      cipher: cipherName,
      alpnProtocol: tlsInfo.alpnProtocol,
      authorized: tlsInfo.authorized,
      authorizationError: tlsInfo.authorizationError,
      hostnameMatch: tlsInfo.hostnameMatch,
      chainLength: tlsInfo.chainLength,
    },
    certificate: {
      ...tlsInfo.leaf,
      daysRemaining,
    },
    hsts: hstsInfo,
    dnsCaa: caaInfo,
    findingsCount: findings.length,
    findings,
    receiptHash,
  };
}

export function getSampleConfigAudit(scenario = "node_python_tls_bypass") {
  const sample = SAMPLE_CONFIGS[scenario] || SAMPLE_CONFIGS.node_python_tls_bypass;
  return {
    scenario: SAMPLE_CONFIGS[scenario] ? scenario : "node_python_tls_bypass",
    ...auditTlsConfig({
      content: sample.content,
      format: sample.format,
      sourcePath: sample.sourcePath,
    }),
  };
}

export function getSampleHostAudit() {
  return {
    ok: true,
    sample: true,
    engine: "tlsguard-x402/1.0.0",
    mode: "live-host-audit",
    host: "legacy-edge.example.com",
    port: 443,
    resolvedIp: "93.184.216.34",
    verdict: "FAIL",
    riskScore: 100,
    tls: {
      protocol: "TLSv1.1",
      cipher: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
      alpnProtocol: "http/1.1",
      authorized: false,
      authorizationError: "CERT_HAS_EXPIRED",
      hostnameMatch: true,
      chainLength: 1,
    },
    certificate: {
      subject: { CN: "legacy-edge.example.com" },
      issuer: { CN: "Example Legacy CA" },
      subjectaltname: "DNS:legacy-edge.example.com",
      daysRemaining: -4,
      keyType: "rsa",
      keyBits: 1024,
    },
    hsts: { checked: true, status: 200, hsts: null },
    dnsCaa: { enforced: false, domain: "example.com", records: [] },
    findingsCount: 6,
    findings: [
      {
        ruleId: "TLS_UNTRUSTED_CHAIN",
        severity: "CRITICAL",
        title: "TLS certificate chain failed trust validation (CERT_HAS_EXPIRED)",
      },
      {
        ruleId: "LIVE_DEPRECATED_TLS_PROTOCOL",
        severity: "CRITICAL",
        title: "Server negotiated deprecated protocol TLSv1.1",
      },
      {
        ruleId: "LIVE_WEAK_CIPHER",
        severity: "CRITICAL",
        title: "Server negotiated weak cipher suite (TLS_RSA_WITH_3DES_EDE_CBC_SHA)",
      },
      {
        ruleId: "LIVE_WEAK_RSA_KEY",
        severity: "CRITICAL",
        title: "Live leaf certificate uses 1024-bit RSA key (< 2048 bits)",
      },
      {
        ruleId: "LIVE_MISSING_HSTS",
        severity: "MEDIUM",
        title: "HTTPS response lacks Strict-Transport-Security (HSTS) header",
      },
      {
        ruleId: "DNS_CAA_MISSING",
        severity: "LOW",
        title: "No DNS CAA record restricts Certificate Authorities for legacy-edge.example.com",
      },
    ],
    receiptHash: "sample-live-tls-audit-sha256",
  };
}

export function generateTlsFixtures({ scenario = "all" } = {}) {
  const entries =
    scenario && scenario !== "all" && SAMPLE_CONFIGS[scenario]
      ? [[scenario, SAMPLE_CONFIGS[scenario]]]
      : Object.entries(SAMPLE_CONFIGS);

  const fixtures = entries.map(([name, item]) => ({
    scenario: name,
    expectedVerdict: item.expectedVerdict,
    input: {
      format: item.format,
      sourcePath: item.sourcePath,
      content: item.content,
    },
  }));

  return {
    ok: true,
    engine: "tlsguard-x402/1.0.0",
    count: fixtures.length,
    fixtures,
  };
}

export { STRONG_SAMPLE_PEM, WEAK_SAMPLE_PEM };
