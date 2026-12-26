#!/usr/bin/env python3
"""Litmiq command-line scanner.

  litmiq-scan [PATH]                 scan a local directory (default: current directory)
  litmiq-scan owner/repo             scan a public GitHub repository
  litmiq-scan --repo owner/repo      same, explicit form
  litmiq-scan owner/repo --remote    use the public Litmiq scan API (https://litmiq.com/api/scan)

Options: --threshold N (default 70), --format text|json|markdown|sarif|all, --json-out F, --md-out F,
         --badge-out F, --sarif-out F, --codequality-out F, --gitlab-sast-out F, --allow-critical, --no-fail, --version
--sarif-out writes SARIF 2.1.0 for GitHub code scanning (github/codeql-action/upload-sarif).
Exit code 1 if score < threshold or (critical findings > 0 unless --allow-critical).
Findings are static pattern-based review signals, not proof of exploitability.
"""
import argparse, datetime, hashlib, json, os, posixpath, re, sys, urllib.error, urllib.parse, urllib.request

__version__ = "1.3.0"
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import scanner, badge

API = "https://litmiq.com/api/scan?repo="
REPO_RE = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
                     r"|^([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})$")

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SARIF_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}


def join_prefix(prefix, path):
    """Path from the repository root for a finding in a scanned subdirectory."""
    prefix = (prefix or "").replace("\\", "/")
    return posixpath.normpath(posixpath.join(prefix, path)) if prefix not in ("", ".", "./") and not prefix.startswith("/") else path


def fingerprints(card):
    """Ordered {fingerprint: finding}. Based on rule, file and line text, not the line number, so moved code keeps its identity."""
    out, seen = {}, {}
    for f in card.get("findings", []):
        base = "\0".join([f.get("rule_id") or "", f.get("file") or "", " ".join((f.get("snippet") or "").split())])
        n = seen[base] = seen.get(base, 0) + 1
        out[hashlib.sha256((base + "\0" + str(n)).encode()).hexdigest()] = f
    return out


def to_codequality(card, prefix=""):
    """GitLab Code Quality report. Repository-level findings have no file, so they stay in the Markdown and JSON reports."""
    level = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor"}
    return [{"description": f["title"] + (". Fix: " + f["fix"] if f.get("fix") else ""), "check_name": f["rule_id"], "fingerprint": k,
             "severity": level.get(f["severity"], "info"), "location": {"path": join_prefix(prefix, f["file"]), "lines": {"begin": max(1, int(f.get("line") or 1))}}}
            for k, f in fingerprints(card).items() if f.get("file")]


def to_gitlab_sast(card, prefix=""):
    """GitLab SAST report, schema 15.2.x."""
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    tool = {"id": "litmiq", "name": "Litmiq", "version": __version__, "vendor": {"name": "Litmiq"}, "url": "https://litmiq.com/"}
    vulns = [{"id": k, "name": f["title"][:255], "description": f["title"] + ". This is a static review signal, not proof of exploitability.",
              "severity": f["severity"].capitalize(), **({"solution": f["fix"]} if f.get("fix") else {}),
              "location": {"file": join_prefix(prefix, f["file"]), "start_line": max(1, int(f.get("line") or 1))},
              "identifiers": [{"type": "litmiq_rule_id", "name": "Litmiq " + f["rule_id"], "value": f["rule_id"]}]}
             for k, f in fingerprints(card).items() if f.get("file")]
    return {"version": "15.2.1", "schema": "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.2.1/dist/sast-report-format.json",
            "scan": {"type": "sast", "status": "success", "start_time": now, "end_time": now, "analyzer": tool, "scanner": tool}, "vulnerabilities": vulns}


def to_sarif(card, prefix=""):
    """SARIF 2.1.0 log of Litmiq findings. Findings are static review signals, not proof of exploitability."""
    rules, rule_index, results = [], {}, []
    prints = {id(f): k for k, f in fingerprints(card).items()}
    for f in card.get("findings", []):
        rid = f.get("rule_id") or "LITMIQ"
        sev = (f.get("severity") or "low").lower()
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            rules.append({
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": f.get("title") or rid},
                "fullDescription": {"text": (f.get("title") or rid) + (". Fix: " + f["fix"] if f.get("fix") else "")},
                "help": {"text": f.get("fix") or "Review this finding.", "markdown": "**Fix:** " + (f.get("fix") or "Review this finding.")},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(sev, "warning")},
                "properties": {"tags": ["security", "litmiq", f.get("category") or "general"],
                               "security-severity": SARIF_SECURITY_SEVERITY.get(sev, "5.0"),
                               "precision": "medium"},
            })
        path = (f.get("file") or "").replace("\\", "/")
        line = int(f.get("line") or 1)
        msg = (f.get("title") or rid) + (". Fix: " + f["fix"] if f.get("fix") else "")
        res = {"ruleId": rid, "ruleIndex": rule_index[rid], "level": SARIF_LEVEL.get(sev, "warning"),
               "message": {"text": msg},
               "properties": {"severity": sev, "category": f.get("category")}}
        loc_uri = join_prefix(prefix, path) if path else "."
        region = {"startLine": max(1, line)}
        if f.get("snippet"):
            region["snippet"] = {"text": f["snippet"]}
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": loc_uri, "uriBaseId": "%SRCROOT%"}, "region": region}}]
        res["partialFingerprints"] = {"litmiqFingerprint/v1": prints[id(f)]}
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Litmiq", "version": card.get("scanner_version", "1.0.0"),
                                "informationUri": "https://litmiq.com/github-action/",
                                "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
            "properties": {"litmiqScore": card.get("score"), "litmiqGrade": card.get("grade"),
                           "note": "Static pattern-based review signals, not proof of exploitability."},
        }],
    }


def parse_repo(s):
    m = REPO_RE.match((s or "").strip())
    if not m:
        return None
    owner, repo = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
    if repo in (".", ".."):
        return None
    return owner + "/" + repo


def fetch_github_repo(full_name):
    import build_index
    gh = build_index.GitHub()
    meta = gh.api(f"/repos/{full_name}")
    return build_index.scan_remote(gh, meta)


def fetch_api(full_name):
    """Scan through the public Litmiq API. Returns the scorecard dict or raises RuntimeError."""
    req = urllib.request.Request(API + urllib.parse.quote(full_name, safe="/"),
                                 headers={"User-Agent": "litmiq-cli/" + __version__, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            card = json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("message") or str(e)
        except Exception:
            msg = str(e)
        raise RuntimeError(f"Litmiq API returned {e.code}: {msg}")
    except (urllib.error.URLError, TimeoutError) as e:
        raise RuntimeError(f"Could not reach the Litmiq API: {e}")
    card.setdefault("severity_counts", {"critical": 0, "high": 0, "medium": 0, "low": 0})
    card.setdefault("findings", [])
    card.setdefault("files_scanned_count", len(card.get("files_scanned") or []))
    card.setdefault("scanner_version", "1.0.0")
    return card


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


def main(argv=None):
    ap = argparse.ArgumentParser(prog=os.path.basename(sys.argv[0]) if argv is None else None,
                                 description="Litmiq Agent & MCP security scan")
    ap.add_argument("path", nargs="?", default=".", help="local directory, or a public GitHub repository as owner/repo")
    ap.add_argument("--repo", help="public GitHub repository (owner/repo) to scan")
    ap.add_argument("--remote", action="store_true", help="scan a GitHub repository through the public Litmiq API instead of the GitHub API")
    ap.add_argument("--threshold", type=int, default=70)
    ap.add_argument("--format", choices=["text", "json", "markdown", "sarif", "all"], default="text")
    ap.add_argument("--json-out")
    ap.add_argument("--md-out")
    ap.add_argument("--badge-out")
    ap.add_argument("--sarif-out", help="write SARIF 2.1.0 results for GitHub code scanning")
    ap.add_argument("--codequality-out", help="write a GitLab Code Quality report")
    ap.add_argument("--gitlab-sast-out", help="write a GitLab SAST report")
    ap.add_argument("--path-prefix", default="", help="path from the repository root to the scanned directory, used in SARIF and GitLab reports")
    ap.add_argument("--allow-critical", action="store_true")
    ap.add_argument("--no-fail", action="store_true")
    ap.add_argument("--version", action="version", version="litmiq-scan " + __version__)
    a = ap.parse_args(argv)
    repo = a.repo
    if not repo and a.path != "." and not os.path.exists(a.path):
        repo = parse_repo(a.path)
        if not repo:
            print(f"litmiq-scan: '{a.path}' is not a directory or a GitHub repository (owner/repo).", file=sys.stderr)
            sys.exit(2)
    if repo:
        repo = parse_repo(repo) or repo
    try:
        if repo and a.remote:
            card = fetch_api(repo)
        elif repo:
            card = fetch_github_repo(repo)
        else:
            if a.remote:
                print("litmiq-scan: --remote only applies to GitHub repositories.", file=sys.stderr)
                sys.exit(2)
            card = scanner.scan_directory(a.path)
    except RuntimeError as e:
        print("litmiq-scan: " + str(e), file=sys.stderr)
        sys.exit(2)
    if repo:
        card["repo"] = repo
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
    if a.sarif_out:
        json.dump(to_sarif(card, a.path_prefix), open(a.sarif_out, "w"), indent=2)
    if a.codequality_out:
        json.dump(to_codequality(card, a.path_prefix), open(a.codequality_out, "w"), indent=2)
    if a.gitlab_sast_out:
        json.dump(to_gitlab_sast(card, a.path_prefix), open(a.gitlab_sast_out, "w"), indent=2)
    if a.format == "json":
        print(json.dumps(card, indent=2))
    elif a.format == "markdown":
        print(md)
    elif a.format == "sarif":
        print(json.dumps(to_sarif(card, a.path_prefix), indent=2))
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
            if a.sarif_out:
                fh.write(f"sarif={a.sarif_out}\n")
    sys.exit(1 if failed and not a.no_fail else 0)


def cli():
    if sys.argv[1:2] == ["inventory"]:      # litmiq inventory: MCP servers on this computer
        import litmiq_inventory
        sys.exit(litmiq_inventory.main(sys.argv[2:], __version__))
    main()


if __name__ == "__main__":
    cli()
