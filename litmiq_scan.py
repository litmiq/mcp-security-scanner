#!/usr/bin/env python3
"""Litmiq scan CLI / GitHub Action entrypoint.

  litmiq_scan.py [PATH]                      scan a local directory
  litmiq_scan.py --repo owner/repo           scan a public GitHub repo (static, via GitHub API)
Options: --threshold N (default 70), --format text|json|markdown|all, --json-out F, --md-out F,
         --badge-out F, --allow-critical, --no-fail
Exit code 1 if score < threshold or (critical findings > 0 unless --allow-critical).
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanner, badge


def fetch_github_repo(full_name):
    import build_index
    gh = build_index.GitHub()
    meta = gh.api(f"/repos/{full_name}")
    return build_index.scan_remote(gh, meta)


def to_markdown(card, threshold, failed, reasons):
    sc = card["severity_counts"]
    lines = [f"## Litmiq Security Scan: {card.get('repo') or ''}", "",
             f"**Score:** {card['score']}/100 &nbsp; **Grade:** {card['grade']} &nbsp; **Threshold:** {threshold}", "",
             f"**Result:** {'FAIL' if failed else 'PASS'}" + (f" ({'; '.join(reasons)})" if reasons else ""), "",
             "| Critical | High | Medium | Low | Files scanned |", "|---|---|---|---|---|",
             f"| {sc['critical']} | {sc['high']} | {sc['medium']} | {sc['low']} | {card['files_scanned_count']} |", ""]
    if card["findings"]:
        lines += ["| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
        for f in card["findings"][:50]:
            loc = f"{f['file']}:{f['line']}" if f["file"] and f["line"] else (f["file"] or "repository")
            lines.append(f"| {f['severity']} | {f['rule_id']} | {loc.replace('|', '/')} | {f['title'].replace('|', '/')} |")
        if len(card["findings"]) > 50:
            lines.append(f"\n_{len(card['findings']) - 50} more findings in the JSON report._")
    else:
        lines.append("No findings.")
    lines += ["", "_Static analysis signals for review, not proof of exploitability. Scanner v" + card["scanner_version"] + "._"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Litmiq Agent & MCP security scan")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--repo")
    ap.add_argument("--threshold", type=int, default=70)
    ap.add_argument("--format", choices=["text", "json", "markdown", "all"], default="text")
    ap.add_argument("--json-out")
    ap.add_argument("--md-out")
    ap.add_argument("--badge-out")
    ap.add_argument("--allow-critical", action="store_true")
    ap.add_argument("--no-fail", action="store_true")
    a = ap.parse_args()
    card = fetch_github_repo(a.repo) if a.repo else scanner.scan_directory(a.path)
    if a.repo:
        card["repo"] = a.repo
    reasons = []
    if card["score"] < a.threshold:
        reasons.append(f"score {card['score']} < threshold {a.threshold}")
    if card["severity_counts"]["critical"] > 0 and not a.allow_critical:
        reasons.append(f"{card['severity_counts']['critical']} critical finding(s)")
    failed = bool(reasons)
    md = to_markdown(card, a.threshold, failed, reasons)
    if a.json_out:
        json.dump(card, open(a.json_out, "w"), indent=2)
    if a.md_out:
        open(a.md_out, "w").write(md)
    if a.badge_out:
        badge.write_badge(card["grade"], a.badge_out)
    if a.format == "json":
        print(json.dumps(card, indent=2))
    elif a.format == "markdown":
        print(md)
    else:
        sc = card["severity_counts"]
        print(f"Litmiq score {card['score']}/100  grade {card['grade']}  "
              f"critical={sc['critical']} high={sc['high']} medium={sc['medium']} low={sc['low']}  files={card['files_scanned_count']}")
        for f in card["findings"][:30]:
            loc = f"{f['file']}:{f['line']}" if f["file"] else "repository"
            print(f"  [{f['severity']:8}] {f['rule_id']:8} {loc}  {f['title']}")
        print(("FAIL: " + "; ".join(reasons)) if failed else "PASS")
        if a.format == "all":
            print(md)
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        open(summ, "a").write(md)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write(f"score={card['score']}\ngrade={card['grade']}\ncritical={card['severity_counts']['critical']}\n")
    sys.exit(1 if failed and not a.no_fail else 0)


if __name__ == "__main__":
    main()
