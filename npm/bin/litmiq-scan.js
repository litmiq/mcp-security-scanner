#!/usr/bin/env node
// litmiq-scan: command-line client for the Litmiq MCP and AI agent security scanner.
//   npx litmiq-scan <owner/repo | github url>   scan a public GitHub repository via https://litmiq.com/api/scan
//   npx litmiq-scan [path]                     scan a local directory with the bundled scanner (needs python3)
// Options: --threshold N (default 70), --json, --sarif, --sarif-out FILE, --json-out FILE,
//          --allow-critical, --no-fail, --version
// Exit code 1 when the score is below the threshold or a critical finding exists (unless --allow-critical / --no-fail).
// Findings are static pattern-based review signals, not proof of exploitability.
"use strict";
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const VERSION = "1.3.0";
const API = "https://litmiq.com/api/scan?repo=";
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };
const SEV = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0" };

function usage() {
  console.log(`litmiq-scan ${VERSION} - Litmiq security scan for MCP servers and AI agents

Usage:
  litmiq-scan <owner/repo | https://github.com/owner/repo>   scan a public GitHub repository
  litmiq-scan [path]                                         scan a local directory (requires python3)
  litmiq-scan inventory [--org-token TOKEN]                  list the MCP servers on this computer (see inventory --help)

Options:
  --threshold N     minimum passing score, 0-100 (default 70)
  --json            print the full JSON scorecard
  --sarif           print SARIF 2.1.0 results
  --json-out FILE   write the JSON scorecard to FILE
  --sarif-out FILE  write SARIF 2.1.0 to FILE (for GitHub code scanning)
  --allow-critical  do not fail on critical findings
  --no-fail         always exit 0
  --version         print the version
  -h, --help        show this help

Docs: https://litmiq.com/integrations`);
}

function parseRepo(input) {
  if (!input) return null;
  let s = String(input).trim().replace(/^git\+/, "").replace(/^git@github\.com:/i, "");
  s = s.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  if (/^github\.com\//i.test(s)) s = s.slice(11);
  else if (/^[a-z0-9.-]+\.[a-z]{2,}\//i.test(s)) return null;
  s = s.split(/[?#]/)[0].replace(/\.git$/i, "");
  const parts = s.split("/").filter(Boolean);
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner) || !/^[A-Za-z0-9._-]{1,100}$/.test(repo) || repo === "." || repo === "..") return null;
  return owner + "/" + repo;
}

function toSarif(card) {
  const rules = [], idx = {}, results = [];
  for (const f of card.findings || []) {
    const rid = f.rule_id || "LITMIQ";
    const sev = String(f.severity || "low").toLowerCase();
    if (!(rid in idx)) {
      idx[rid] = rules.length;
      rules.push({
        id: rid, name: rid.replace(/-/g, ""),
        shortDescription: { text: f.title || rid },
        fullDescription: { text: (f.title || rid) + (f.fix ? ". Fix: " + f.fix : "") },
        help: { text: f.fix || "Review this finding.", markdown: "**Fix:** " + (f.fix || "Review this finding.") },
        defaultConfiguration: { level: LEVEL[sev] || "warning" },
        properties: { tags: ["security", "litmiq", f.category || "general"], "security-severity": SEV[sev] || "5.0", precision: "medium" },
      });
    }
    const region = { startLine: Math.max(1, parseInt(f.line || 1, 10)) };
    if (f.snippet) region.snippet = { text: f.snippet };
    results.push({
      ruleId: rid, ruleIndex: idx[rid], level: LEVEL[sev] || "warning",
      message: { text: (f.title || rid) + (f.fix ? ". Fix: " + f.fix : "") },
      properties: { severity: sev, category: f.category },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.file || ".", uriBaseId: "%SRCROOT%" }, region } }],
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Litmiq", version: card.scanner_version || "1.0.0", informationUri: "https://litmiq.com/github-action/", rules } },
      results, invocations: [{ executionSuccessful: true }],
      properties: { litmiqScore: card.score, litmiqGrade: card.grade, note: "Static pattern-based review signals, not proof of exploitability." },
    }],
  };
}

function gate(card, o) {
  const sc = card.severity_counts || {};
  const reasons = [];
  if (card.score < o.threshold) reasons.push(`score ${card.score} < threshold ${o.threshold}`);
  if ((sc.critical || 0) > 0 && !o.allowCritical) reasons.push(`${sc.critical} critical finding(s)`);
  return reasons;
}

async function scanRemote(repo, o) {
  let res;
  try {
    res = await fetch(API + encodeURIComponent(repo), { headers: { "User-Agent": "litmiq-scan-npm/" + VERSION, Accept: "application/json" } });
  } catch (e) {
    console.error("litmiq-scan: could not reach the Litmiq API: " + e.message);
    return 2;
  }
  let card;
  try { card = await res.json(); } catch { card = {}; }
  if (!res.ok) {
    console.error(`litmiq-scan: Litmiq API returned ${res.status}: ${card.message || res.statusText}` + (card.hint ? " " + card.hint : ""));
    return 2;
  }
  const reasons = gate(card, o);
  const failed = reasons.length > 0;
  if (o.jsonOut) fs.writeFileSync(o.jsonOut, JSON.stringify(card, null, 2));
  if (o.sarifOut) fs.writeFileSync(o.sarifOut, JSON.stringify(toSarif(card), null, 2));
  if (o.json) console.log(JSON.stringify(card, null, 2));
  else if (o.sarif) console.log(JSON.stringify(toSarif(card), null, 2));
  else {
    const sc = card.severity_counts || {};
    const files = card.files_scanned_count ?? (Array.isArray(card.files_scanned) ? card.files_scanned.length : 0);
    console.log(`Litmiq score ${card.score}/100  grade ${card.grade}  critical=${sc.critical || 0} high=${sc.high || 0} medium=${sc.medium || 0} low=${sc.low || 0}  files=${files}  (${card.full_name}, ${card.source === "index" ? "Security Index" : "live scan"})`);
    for (const f of (card.findings || []).slice(0, 30)) {
      const loc = f.file ? f.file + (f.line ? ":" + f.line : "") : "repository";
      console.log(`  [${String(f.severity).padEnd(8)}] ${String(f.rule_id).padEnd(8)} ${loc}  ${f.title}`);
    }
    if (card.scorecard_url) console.log("Scorecard: " + card.scorecard_url);
    console.log(failed ? "FAIL: " + reasons.join("; ") : "PASS");
    console.log("Static analysis signals for review, not proof of exploitability.");
  }
  return failed && !o.noFail ? 1 : 0;
}

function scanLocal(target, o) {
  const py = ["python3", "python"].find((p) => spawnSync(p, ["--version"], { stdio: "ignore" }).status === 0);
  if (!py) {
    console.error("litmiq-scan: scanning a local directory needs python3. To scan a public GitHub repository without Python, pass owner/repo.");
    return 2;
  }
  const script = path.join(__dirname, "..", "scanner", "litmiq_scan.py");
  const args = [script, target, "--threshold", String(o.threshold)];
  if (o.json) args.push("--format", "json");
  if (o.sarif) args.push("--format", "sarif");
  if (o.jsonOut) args.push("--json-out", o.jsonOut);
  if (o.sarifOut) args.push("--sarif-out", o.sarifOut);
  if (o.allowCritical) args.push("--allow-critical");
  if (o.noFail) args.push("--no-fail");
  const r = spawnSync(py, args, { stdio: "inherit" });
  return r.status === null ? 2 : r.status;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === "inventory") return require("../lib/inventory-cli.js").main(argv.slice(1), { version: VERSION, script: __filename });
  const o = { threshold: 70, json: false, sarif: false, jsonOut: null, sarifOut: null, allowCritical: false, noFail: false };
  let target = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") { usage(); return 0; }
    if (a === "--version" || a === "-v") { console.log(VERSION); return 0; }
    if (a === "--json") o.json = true;
    else if (a === "--sarif") o.sarif = true;
    else if (a === "--allow-critical") o.allowCritical = true;
    else if (a === "--no-fail") o.noFail = true;
    else if (a === "--threshold") o.threshold = parseInt(argv[++i], 10);
    else if (a.startsWith("--threshold=")) o.threshold = parseInt(a.slice(12), 10);
    else if (a === "--json-out") o.jsonOut = argv[++i];
    else if (a === "--sarif-out") o.sarifOut = argv[++i];
    else if (a.startsWith("-")) { console.error("litmiq-scan: unknown option " + a); return 2; }
    else if (target === null) target = a;
    else { console.error("litmiq-scan: unexpected argument " + a); return 2; }
  }
  if (!Number.isFinite(o.threshold) || o.threshold < 0 || o.threshold > 100) { console.error("litmiq-scan: --threshold must be a number from 0 to 100"); return 2; }
  if (target && fs.existsSync(target) && fs.statSync(target).isDirectory()) return scanLocal(target, o);
  if (!target) return scanLocal(".", o);
  const repo = parseRepo(target);
  if (!repo) { console.error(`litmiq-scan: '${target}' is not a directory or a GitHub repository (owner/repo).`); return 2; }
  return scanRemote(repo, o);
}

main().then((code) => { process.exitCode = code; }, (e) => { console.error("litmiq-scan: " + e.message); process.exitCode = 2; });
