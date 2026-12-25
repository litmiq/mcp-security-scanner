#!/usr/bin/env python3
"""Post one Litmiq comment on a pull request and update it on later pushes.

Runs only when the action input pr-comment is "true" and the event is a pull request.
Reads litmiq-report.json (this pull request) and, when present, the report for the base commit (LITMIQ_BASE_REPORT).
Needs pull-requests: write. Without it, for example on pull requests from forks, it prints a warning and exits 0.
Source snippets are never included in the comment, because a finding can sit on a line that holds a secret.
"""
import json, os, re, sys, urllib.error, urllib.parse, urllib.request
import litmiq_scan

SEVS = ("critical", "high", "medium", "low")
MAX_ROWS = 20


def clean(s, limit=160):
    """Make repository-controlled text safe inside a Markdown table cell."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or ""))[:limit]
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\|`*_\[\]~#!])", r"\\\1", s).replace("@", "&#64;")


def location(f, prefix, blob):
    if not f.get("file"):
        return "whole repository"
    path = litmiq_scan.join_prefix(prefix, f["file"])
    line = f.get("line")
    label = clean(path + (f":{line}" if line else ""))
    if not blob:
        return label
    return f"[{label}]({blob}/{urllib.parse.quote(path, safe='/')}{f'#L{line}' if line else ''})"


def table(findings, prefix, blob):
    rows = ["| Severity | Finding | Location |", "| --- | --- | --- |"]
    for f in findings[:MAX_ROWS]:
        rows.append(f"| {f['severity'].capitalize()} | {clean(f['title'])} (`{f['rule_id']}`) | {location(f, prefix, blob)} |")
    if len(findings) > MAX_ROWS:
        rows.append(f"\n{len(findings) - MAX_ROWS} more in the workflow run's job summary.")
    return "\n".join(rows)


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def render(card, base, threshold, fail_critical, prefix="", blob="", base_blob="", run_url="", marker=""):
    sc = card["severity_counts"]
    reasons = []
    if card["score"] < threshold:
        reasons.append(f"the score is below the threshold of {threshold}")
    if fail_critical and sc["critical"]:
        reasons.append(f"there {'is' if sc['critical'] == 1 else 'are'} {plural(sc['critical'], 'critical finding')}")
    out = [marker, f"### Litmiq security scan: grade {card['grade']}, {card['score']}/100", ""]
    out.append(f"**{'Failed' if reasons else 'Passed'}**" + (f" because {' and '.join(reasons)}." if reasons else f" (threshold {threshold})."))
    out.append("")
    findings = card["findings"]
    if base is None:
        out += ["No comparison with the base branch was possible for this run.", ""]
        new = None
    else:
        now, before = litmiq_scan.fingerprints(card), litmiq_scan.fingerprints(base)
        new = [f for k, f in now.items() if k not in before]
        fixed = [f for k, f in before.items() if k not in now]
        d = card["score"] - base["score"]
        change = "no change in score" if d == 0 else f"{'up' if d > 0 else 'down'} {plural(abs(d), 'point')}"
        out += ["| | Base | This pull request |", "| --- | --- | --- |",
                f"| Grade | {base['grade']} ({base['score']}/100) | {card['grade']} ({card['score']}/100), {change} |"]
        out += [f"| {s.capitalize()} | {base['severity_counts'][s]} | {sc[s]} |" for s in SEVS]
        out.append("")
        if new:
            out += [f"#### {plural(len(new), 'new finding')}", "", table(new, prefix, blob), ""]
        else:
            out += ["No new findings in this pull request.", ""]
        if fixed:
            out += [f"<details><summary>{plural(len(fixed), 'finding')} no longer present</summary>", "", table(fixed, prefix, base_blob), "", "</details>", ""]
    if findings and (new is None or len(new) < len(findings)):
        out += [f"<details><summary>All {plural(len(findings), 'finding')}</summary>", "", table(findings, prefix, blob), "", "</details>", ""]
    elif not findings:
        out += ["No findings.", ""]
    links = "[Litmiq](https://litmiq.com/github-action/)"
    if run_url:
        links = f"[Full report]({run_url}) · " + links
    out.append(f"<sub>Static review signals, not proof of exploitability. {links}</sub>")
    return "\n".join(out)[:65000]


def api(method, url, token, body=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json", "User-Agent": "litmiq-action"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"null")


def upsert(base_url, repo, number, token, body, marker, call=api):
    """Update this action's earlier comment, or create it. Only comments written by a bot are considered."""
    page = 1
    while page <= 30:
        batch = call("GET", f"{base_url}/repos/{repo}/issues/{number}/comments?per_page=100&page={page}", token)
        for c in batch:
            if (c.get("body") or "").startswith(marker) and (c.get("user") or {}).get("type") == "Bot":
                call("PATCH", f"{base_url}/repos/{repo}/issues/comments/{c['id']}", token, {"body": body})
                return "updated"
        if len(batch) < 100:
            break
        page += 1
    call("POST", f"{base_url}/repos/{repo}/issues/{number}/comments", token, {"body": body})
    return "created"


def load(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError, TypeError):
        return None


def main():
    e = os.environ
    event = load(e.get("GITHUB_EVENT_PATH")) or {}
    pr = event.get("pull_request")
    card = load("litmiq-report.json")
    if not pr or not card:
        print("Litmiq pull request comment skipped: " + ("no scan report." if pr else "not a pull request event."))
        return 0
    repo, server = e["GITHUB_REPOSITORY"], e.get("GITHUB_SERVER_URL", "https://github.com")
    head = pr["head"]
    head_repo = (head.get("repo") or {}).get("full_name") or repo
    remote = bool(e.get("LITMIQ_REPO"))
    prefix = "" if remote else e.get("LITMIQ_PATH", ".")
    key = re.sub(r"[^A-Za-z0-9_./-]", "", e.get("LITMIQ_REPO") or prefix) or "."
    marker = f"<!-- litmiq-scan:{key} -->"
    body = render(card, load(e.get("LITMIQ_BASE_REPORT")), int(e.get("LITMIQ_THRESHOLD") or 70), e.get("LITMIQ_FAIL_CRIT", "true") == "true",
                  prefix, "" if remote else f"{server}/{head_repo}/blob/{head['sha']}", "" if remote else f"{server}/{repo}/blob/{pr['base']['sha']}",
                  f"{server}/{repo}/actions/runs/{e['GITHUB_RUN_ID']}" if e.get("GITHUB_RUN_ID") else "", marker)
    try:
        print("Litmiq pull request comment " + upsert(e.get("GITHUB_API_URL", "https://api.github.com"), repo, pr["number"], e.get("GITHUB_TOKEN", ""), body, marker) + ".")
    except urllib.error.HTTPError as err:
        hint = " Give the job pull-requests: write. Pull requests from forks get a read-only token, so the comment is skipped there." if err.code in (401, 403, 404) else ""
        print(f"::warning::Litmiq could not post the pull request comment (HTTP {err.code}).{hint}")
    except Exception as err:
        print(f"::warning::Litmiq could not post the pull request comment ({type(err).__name__}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
