#!/usr/bin/env node
import fs from "node:fs";
import readline from "node:readline";
import {
  auditLiveTlsHost,
  auditTlsConfig,
  generateTlsFixtures,
  getSampleConfigAudit,
  getSampleHostAudit,
} from "../src/tlsEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const idx = args.indexOf("--audit");
  const targetFile = args[idx + 1];
  if (args.includes("--sample") || !targetFile || targetFile.startsWith("--")) {
    console.log(JSON.stringify(getSampleConfigAudit(getArg("--scenario", "node_python_tls_bypass")), null, 2));
  } else {
    const out = auditTlsConfig({
      content: fs.readFileSync(targetFile, "utf8"),
      format: getArg("--format", "auto"),
      sourcePath: targetFile,
    });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "FAIL") process.exitCode = 1;
  }
} else if (args.includes("--host")) {
  const hostArg = getArg("--host");
  if (args.includes("--sample") || !hostArg) {
    console.log(JSON.stringify(getSampleHostAudit(), null, 2));
  } else {
    const out = await auditLiveTlsHost({ host: hostArg, port: Number(getArg("--port", "443")) });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "FAIL") process.exitCode = 1;
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateTlsFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`TLSGuard x402 CLI (https://tlsguard.psyverse.fun)
Usage:
  tlsguard-x402 --stdio
  tlsguard-x402 --audit <file> [--format auto|pem_cert|nginx|caddy|nodejs|python|golang|kubernetes]
  tlsguard-x402 --audit --sample [--scenario node_python_tls_bypass]
  tlsguard-x402 --host <hostname> [--port 443]
  tlsguard-x402 --fixtures [all|node_python_tls_bypass|...]`);
}
