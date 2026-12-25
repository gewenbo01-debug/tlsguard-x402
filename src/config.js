export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/tlsguard-x402";
export const SERVICE_NAME = "TLSGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://tlsguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/tlsguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/tlsguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/tlsguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "tlsguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditConfigUsd: 0.002,
  auditConfigAtomic: "2000",
  auditHostUsd: 0.003,
  auditHostAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: {
      USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "audit", scenario: "node_python_tls_bypass", label: "Node & Python Disabled Cert Verification (FAIL)" },
  { mode: "audit", scenario: "nginx_legacy_tls10_weak_cipher", label: "Nginx TLSv1.0 + RC4 + optional_no_ca mTLS (FAIL)" },
  { mode: "audit", scenario: "go_mtls_insecure_skip_verify", label: "Go InsecureSkipVerify + Leaked Private Key (FAIL)" },
  { mode: "audit", scenario: "weak_self_signed_pem_cert", label: "1024-bit Self-Signed PEM Cert Without SAN (FAIL)" },
  { mode: "audit", scenario: "hardened_nginx_tls13_mtls", label: "Hardened Nginx TLS 1.3 + mTLS + HSTS Preload (PASS)" },
  { mode: "host", scenario: "legacy_tls_handshake_sample", label: "Calibrated Live TLS Handshake & CAA Failure (FAIL)" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 TLS/X.509 Chaos Fixtures" },
];

export const TLSGUARD_GUIDES = [
  {
    slug: "catch-rejectunauthorized-false-and-tls-verification-bypass",
    title: "Catch rejectUnauthorized: false, verify=False, and InsecureSkipVerify Before Prod MITM",
    description:
      "Deterministic static scanner to catch Node NODE_TLS_REJECT_UNAUTHORIZED=0, Python CERT_NONE, and Go InsecureSkipVerify before 0-click TLS bypasses hit production.",
    summary:
      "A single temporary debugging flag like NODE_TLS_REJECT_UNAUTHORIZED=0 or verify=False silently disables X.509 certificate verification across every outbound webhook, OAuth exchange, and payment call in your app.",
    competitor: "Manual grep & runtime curl",
    competitorRule:
      "Simple curl health checks only test whether port 443 responds 200; they never inspect client-side TLS verification bypasses in application code or mTLS fallback rules.",
    pitfalls: [
      "`NODE_TLS_REJECT_UNAUTHORIZED=0` in `.env` disables certificate validation process-wide, including Stripe and database drivers.",
      "`ssl_verify_client optional_no_ca` in Nginx accepts arbitrary untrusted client certificates without validating against your CA.",
      "Passing `-k` or `--insecure` in CI curl commands silently exposes artifact downloads to trivial MITM.",
    ],
    rows: [
      ["Audit Speed", "< 5 ms deterministic static + X.509 parse", "30-90 min manual repo grep"],
      ["Multi-Language Coverage", "Node, Python, Go, Nginx, Caddy, K8s, PEM", "Separate linter per stack"],
      ["X.509 Key/SAN Decode", "Native Node X509Certificate DER inspection", "Requires external openssl pipe"],
      ["Automation Cost", "$0.002 Base USDC (or $19 MIT kit)", "Repeated security incident hours"],
    ],
    faqs: [
      {
        q: "Does TLSGuard require uploading private keys to check certificates?",
        a: "No. Never paste private keys into any external service. TLSGuard analyzes public X.509 certificates and config snippets statelessly in RAM, and its CLI runs 100% offline (`npx -y github:gewenbo01-debug/tlsguard-x402 --audit nginx.conf`).",
      },
      {
        q: "Why does TLSGuard flag NODE_TLS_REJECT_UNAUTHORIZED=0 as CRITICAL?",
        a: "Setting it to 0 disables certificate chain and hostname validation for the entire Node.js process, making every HTTPS request vulnerable to active MITM interception.",
      },
      {
        q: "What languages and config formats are supported?",
        a: "Auto-detection covers PEM X.509 certificates, Nginx, Caddy, Node.js/TypeScript, Python requests/ssl, Go crypto/tls, Kubernetes Ingress/TLS YAML, and .env files.",
      },
      {
        q: "Can AI coding agents run TLSGuard automatically before merging PRs?",
        a: "Yes. Connect https://tlsguard.psyverse.fun/mcp over Streamable HTTP or run `tlsguard-x402 --stdio` with readOnlyHint=true.",
      },
      {
        q: "Does TLSGuard store submitted configs or certificates?",
        a: "No. Payloads are evaluated in memory and discarded immediately after computing findings and a SHA-256 receipt.",
      },
    ],
  },
  {
    slug: "audit-x509-pem-certificates-rsa-key-size-and-san-wildcards",
    title: "Audit X.509 PEM Certificates for 1024-bit Keys, Missing SANs, and Imminent Expiry",
    description:
      "Parse raw X.509 PEM chains natively to detect <2048-bit RSA keys, SHA-1 signatures, missing SubjectAltName extensions, and self-signed leaf certs.",
    summary:
      "Modern TLS clients reject certificates missing SubjectAltName (SAN) extensions or using <2048-bit RSA keys even when the Common Name looks right. Inspecting raw PEM blocks catches broken renewals before deploy.",
    competitor: "openssl x509 -text",
    competitorRule:
      "`openssl x509 -text` dumps raw ASN.1 text with no automated pass/fail scoring, no 21-day expiry threshold, and no multi-cert chain validation.",
    pitfalls: [
      "Leaf certs with CN only and no `subjectAltName` fail strict TLS hostname checks in Go, Chrome, and Node 20+.",
      "Legacy 1024-bit RSA or SHA-1 signatures expose services to collision and factorization attacks.",
      "Forgetting intermediate CA certs in `fullchain.pem` causes intermittent validation failures on mobile and Linux clients.",
    ],
    rows: [
      ["ASN.1 PEM Parsing", "Native crypto.X509Certificate per block", "Manual text reading"],
      ["Key Bit Enforcement", "Flags RSA < 2048 & EC < 256", "Hidden in verbose dump"],
      ["Expiry Thresholds", "CRITICAL <= 0d / < 7d, HIGH < 21d", "Manual date math"],
      ["Cost", "$0.002 Base USDC or $19 self-host", "Surprise cert outages"],
    ],
    faqs: [
      {
        q: "Can TLSGuard inspect concatenated fullchain.pem bundles?",
        a: "Yes. Every `-----BEGIN CERTIFICATE-----` block in the input is parsed individually, reporting leaf vs CA constraints, key bits, expiry days, and SAN entries.",
      },
      {
        q: "Why are certificates without SubjectAltName flagged?",
        a: "RFC 6125 and modern TLS stacks ignore the Common Name fallback and require matching DNS/IP entries inside the Subject Alternative Name extension.",
      },
      {
        q: "Does TLSGuard catch leaked private keys accidentally pasted in configs?",
        a: "Yes. Any `BEGIN PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY` block triggers an immediate CRITICAL `EXPOSED_PRIVATE_KEY_BLOCK` finding.",
      },
      {
        q: "Can I run PEM checks in GitHub Actions without network access?",
        a: "Yes. The zero-network CLI and $19 MIT hardening kit run completely offline inside CI runners.",
      },
      {
        q: "How accurate is the expiry check?",
        a: "It parses the exact X.509 `validTo` timestamp in UTC and calculates remaining days deterministically.",
      },
    ],
  },
  {
    slug: "live-tls-handshake-alpn-hsts-preload-and-dns-caa-audit",
    title: "Verify Live TLS 1.3 Handshakes, ALPN h2, HSTS Preload, and DNS CAA Records",
    description:
      "SSRF-safe live TLS probe verifying negotiated TLS protocol, AEAD cipher suites, X.509 chain length, HSTS max-age, and DNS CAA issuer locks.",
    summary:
      "Even with a valid Let's Encrypt certificate, missing DNS CAA records allow any rogue CA to mint certificates for your domain, and missing HSTS leaves the first HTTP hop exposed to stripping attacks.",
    competitor: "SSL Labs manual web form",
    competitorRule:
      "Browser-only SSL scanners take 60-120 seconds per host and have no x402 API, MCP tool, or deterministic JSON contract for AI agents.",
    pitfalls: [
      "Without a `CAA` DNS record (`0 issue \"letsencrypt.org\"`), any of 100+ public CAs can issue a valid cert for your domain.",
      "HSTS headers with `max-age < 31536000` or missing `includeSubDomains` fail preload eligibility.",
      "Allowing TLSv1.0 or TLSv1.1 fallback exposes APIs to downgrade attacks.",
    ],
    rows: [
      ["Probe Latency", "~400-1500 ms SSRF-pinned socket", "60-120s browser queue"],
      ["DNS CAA & HSTS Check", "Included in single JSON verdict", "Separate DNS + curl tools"],
      ["Private IP Protection", "Blocks RFC1918, loopback & link-local", "Manual firewall rules"],
      ["Agent Integration", "x402 ($0.003) + Streamable HTTP MCP", "HTML scraping only"],
    ],
    faqs: [
      {
        q: "How does TLSGuard prevent SSRF when probing live hosts?",
        a: "It resolves DNS first, rejects all loopback, link-local, RFC1918, CGNAT, and IPv6 ULA ranges, and pins the validated public IP directly into `tls.connect`.",
      },
      {
        q: "What does a DNS CAA check verify?",
        a: "It queries DNS `CAA` records on the target hostname and its apex domain to verify certificate issuance is explicitly restricted to authorized Certificate Authorities.",
      },
      {
        q: "What happens if a host presents an expired or self-signed cert?",
        a: "TLSGuard still completes the TLS handshake inspection safely, captures the exact `authorizationError` and peer X.509 metadata, and returns a structured FAIL verdict.",
      },
      {
        q: "What HSTS criteria are checked?",
        a: "TLSGuard checks for `Strict-Transport-Security`, `max-age >= 31536000` (1 year), `includeSubDomains`, and `preload` directives.",
      },
      {
        q: "How much does a live host audit cost?",
        a: "GET `/api/sample/host` is free; live SSRF-safe `POST /api/tls/audit-host` is $0.003 Base USDC via x402.",
      },
    ],
  },
  {
    slug: "harden-nginx-and-caddy-mtls-against-0-click-tls-bugs",
    title: "Harden Nginx, Caddy, and mTLS Gateways Against 0-Click TLS Parser & Downgrade Bugs",
    description:
      "Production checklist for TLSv1.3 cipher selection, strict mTLS client-CA enforcement, OCSP stapling, and ALPN negotiation on Nginx and Caddy.",
    summary:
      "Recent 0-click transport bugs prove that permissive TLS parsers, legacy cipher fallbacks, and partial mTLS validation turn internal services into external entry points.",
    competitor: "Default distro nginx.conf",
    competitorRule:
      "Default OS packages ship conservative legacy compatibility blocks (`TLSv1 TLSv1.1` or missing `ssl_stapling`) that silently weaken transport security.",
    pitfalls: [
      "Leaving `TLSv1` or `TLSv1.1` in `ssl_protocols` violates PCI-DSS and enables downgrade probing.",
      "Using `HIGH:!aNULL:!MD5` without excluding `3DES` or `RC4` retains weak block ciphers.",
      "Enabling `ssl_verify_client optional` without inspecting `$ssl_client_verify` inside upstream apps creates auth bypasses.",
    ],
    rows: [
      ["Protocol Floor", "Enforces TLSv1.2 + TLSv1.3 minimum", "Allows legacy TLSv1.0/1.1"],
      ["mTLS Enforcement", "Flags optional_no_ca & RequestClientCert", "Silent auth bypass risk"],
      ["HSTS & Stapling", "Checks max-age=31536000 & stapling", "Omitted in defaults"],
      ["Remediation", "Drop-in Nginx/Caddy/Node snippets", "Manual trial & error"],
    ],
    faqs: [
      {
        q: "Should I enable TLSv1.2 alongside TLSv1.3 or TLSv1.3 only?",
        a: "For modern API-to-API and mTLS gateways, TLSv1.3-only is ideal; for public web portals supporting older clients, `TLSv1.2 TLSv1.3` with strict ECDHE AEAD ciphers is safe.",
      },
      {
        q: "Why does TLSGuard warn on `ssl_verify_client optional_no_ca`?",
        a: "`optional_no_ca` skips verifying the client certificate chain against `ssl_client_certificate`, letting any attacker forge a self-signed client cert.",
      },
      {
        q: "Are Caddy configurations supported?",
        a: "Yes. TLSGuard checks Caddy `protocols`, `tls`, and `insecure_skip_verify` directives automatically.",
      },
      {
        q: "Can I get copy-paste hardened config templates?",
        a: "Yes. Both the 2-file free sample kit (`/api/sample-kit`) and the $19 6-file MIT Hardening Kit include ready-to-deploy Nginx, Caddy, and Node TLS 1.3 baselines.",
      },
      {
        q: "How fast does an Nginx config audit run?",
        a: "Under 5 milliseconds deterministically in Node 20+ with zero external calls.",
      },
    ],
  },
  {
    slug: "ci-cd-tls-expiry-and-certificate-pinning-gate-github-actions",
    title: "Add a Zero-Cost TLS Config & Certificate Expiry Gate to GitHub Actions",
    description:
      "Block `rejectUnauthorized: false`, leaked PEM private keys, and expiring production certs in CI before deployment using TLSGuard CLI or the $19 MIT kit.",
    summary:
      "Preventing a 3 AM expired-cert outage or an accidental `InsecureSkipVerify: true` commit takes a 15-line deterministic CI step rather than expensive enterprise SaaS.",
    competitor: "Commercial ASM SaaS ($99+/mo)",
    competitorRule:
      "Cloud ASM dashboards alert after broken code is already merged and deployed to production, whereas a pre-merge CI gate blocks bad TLS flags on the PR.",
    pitfalls: [
      "External uptime monitors only scream after a certificate expires or an insecure commit ships.",
      "AI coding assistants frequently inject `rejectUnauthorized: false` or `verify=False` as a quick fix during local debugging.",
      "Secrets scanners miss PEM blocks or insecure TLS flags inside test/staging configs that later reach production.",
    ],
    rows: [
      ["Blocking Stage", "Pre-merge PR & release gate", "Post-deploy alert"],
      ["Runtime Footprint", "Zero-dependency Node 20+ CLI", "Heavy agent or SaaS OAuth"],
      ["Self-Host Price", "$19 one-time MIT (or $0.002/call)", "$99-$499/mo recurring"],
      ["Deterministic Exit Code", "Exit 1 on FAIL verdict", "Webhook noise"],
    ],
    faqs: [
      {
        q: "How do I run TLSGuard in GitHub Actions?",
        a: "Run `npx -y github:gewenbo01-debug/tlsguard-x402 --audit ./nginx.conf` (exits non-zero on FAIL) or embed the standalone workflow from the $19 MIT Hardening Kit.",
      },
      {
        q: "Why do AI coding tools introduce TLS bugs?",
        a: "When debugging self-signed local certs, LLMs often emit `rejectUnauthorized: false` or `verify=False`, which silently survives code review unless gated deterministically.",
      },
      {
        q: "Can I verify live staging endpoints from CI too?",
        a: "Yes. Run `tlsguard-x402 --host staging.example.com` to verify cert expiry, SAN match, HSTS, and CAA before promoting to production.",
      },
      {
        q: "What payment rails unlock the $19 self-hosted kit?",
        a: "USDC or USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism via instant on-chain receipt verification, plus PayPal, WeChat Pay, and Alipay.",
      },
      {
        q: "Is the kit licensed for commercial teams?",
        a: "Yes. All 6 files in `tlsguard-hardening-kit-v1.0.zip` ship under the permissive MIT License with unlimited internal and client deployments.",
      },
    ],
  },
];
