#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { DEMO_HAR, formatHarReport, sanitizeHar } from "../src/index.mjs";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`har-file-sanitizer-cli — Offline HTTP Archive (.har) sanitizer & leak auditor

Usage:
  node bin/cli.mjs --demo
  node bin/cli.mjs --demo --json
  node bin/cli.mjs --in examples/sample-session.har --out clean.har

Options:
  --demo                 Run sanitization against the bundled synthetic HAR sample
  --in <file>            Path to input .har file
  --out <file>           Optional path to write the sanitized .har JSON
  --drop-bodies          Strip request postData and response content bodies
  --keep-hosts <csv>     Comma-separated allowlist of hostnames to keep
  --json                 Emit structured JSON summary (and residual findings)
  --help                 Show this help text
`);
}

function readVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

if (args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let inputHar;
if (args.includes("--demo")) {
  inputHar = DEMO_HAR;
} else {
  const inFile = readVal("--in");
  if (!inFile) {
    printHelp();
    process.exit(1);
  }
  inputHar = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), inFile), "utf8"));
}

const keepHostsRaw = readVal("--keep-hosts");
const result = sanitizeHar(inputHar, {
  dropBodies: args.includes("--drop-bodies"),
  keepHosts: keepHostsRaw ? keepHostsRaw.split(",").map((s) => s.trim()).filter(Boolean) : [],
});

const outFile = readVal("--out");
if (outFile) {
  fs.writeFileSync(path.resolve(process.cwd(), outFile), JSON.stringify(result.sanitizedHar, null, 2) + "\n", "utf8");
}

if (args.includes("--json")) {
  console.log(JSON.stringify({ summary: result.summary, residualFindings: result.residualFindings }, null, 2));
} else {
  console.log(formatHarReport(result));
}
