#!/usr/bin/env python3
"""Build the Litmiq Security Index from real public GitHub repositories.

Static analysis only: reads public repo metadata, file trees and file contents via the
GitHub API / raw.githubusercontent.com. Never contacts the projects' own live endpoints.
"""
import base64, json, os, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scanner

DATA = os.path.join(HERE, "data")
REPOS_DIR = os.path.join(DATA, "repos")
TARGET = int(os.environ.get("LITMIQ_TARGET", "560"))
MAX_FILES = 12
API = "https://api.github.com"
QUERIES = [
    "topic:mcp-server",
    '"@modelcontextprotocol/sdk" in:readme',
    "fastmcp in:name,description,readme",
    "mcp-server in:name",
    "model-context-protocol in:name,description",
    "topic:mcp",
    "topic:model-context-protocol",
    "mcp server in:description",
    "topic:ai-agents mcp",
]
import re
RELEVANT_RE = re.compile(r"mcp|model[ -]context[ -]protocol|fastmcp|agent", re.I)
GH_CONFIG_DIR = os.environ.get("GH_CONFIG_DIR", os.path.expanduser("~/.config/gh"))


def get_token():
    env = dict(os.environ, GH_CONFIG_DIR=GH_CONFIG_DIR)
    try:
        t = subprocess.run(["gh", "auth", "token"], env=env, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:
        t = ""
    return t or os.environ.get("GITHUB_TOKEN", "")


class GitHub:
    def __init__(self):
        self.token = get_token()
        self.lock = threading.Lock()
        self.calls = 0

    def _req(self, url, accept="application/vnd.github+json"):
        headers = {"Accept": accept, "User-Agent": "litmiq-scanner", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        for attempt in range(6):
            try:
                with self.lock:
                    self.calls += 1
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=45) as r:
                    return r.status, dict(r.headers), r.read()
            except urllib.error.HTTPError as e:
                hdrs = dict(e.headers or {})
                if e.code in (403, 429):
                    reset = hdrs.get("X-RateLimit-Reset") or hdrs.get("x-ratelimit-reset")
                    retry = hdrs.get("Retry-After") or hdrs.get("retry-after")
                    wait = int(retry) if retry else (max(5, int(reset) - int(time.time()) + 2) if reset else 30)
                    wait = min(wait, 900)
                    print(f"  rate limited ({e.code}); sleeping {wait}s", flush=True)
                    time.sleep(wait)
                    continue
                if e.code in (500, 502, 503, 504):
                    time.sleep(3 * (attempt + 1)); continue
                return e.code, hdrs, b""
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(3 * (attempt + 1))
        return 0, {}, b""

    def api(self, path, params=None):
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        st, _, body = self._req(url)
        if st != 200:
            raise RuntimeError(f"GitHub API {path} -> {st}")
        return json.loads(body)

    def api_raw(self, path):
        st, _, body = self._req(API + path)
        return st, body


def collect_candidates(gh):
    found = {}
    for q in QUERIES:
        for page in range(1, 11):
            try:
                res = gh.api("/search/repositories", {"q": q + " fork:false archived:false", "sort": "stars",
                                                      "order": "desc", "per_page": 100, "page": page})
            except RuntimeError as e:
                print("  search error:", e); break
            items = res.get("items", [])
            for it in items:
                if it.get("private") or it.get("fork"):
                    continue
                fn = it["full_name"]
                if fn.lower() not in found:
                    it["_query"] = q
                    found[fn.lower()] = it
            print(f"  query={q!r} page={page} got={len(items)} unique={len(found)}", flush=True)
            if len(items) < 100:
                break
            time.sleep(2.2)  # search: 30 req/min
        time.sleep(2.2)
    cands = sorted(found.values(), key=lambda r: (-r["stargazers_count"], r["full_name"].lower()))
    return cands


PRIORITY_NAMES = ("server", "index", "main", "mcp", "tools", "tool", "app", "cli", "transport", "handler")
MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg")


def pick_files(tree):
    blobs = [t for t in tree if t.get("type") == "blob"]
    paths = [t["path"] for t in blobs]
    chosen = []
    # manifests (root first)
    mans = [p for p in paths if os.path.basename(p).lower() in MANIFESTS or os.path.basename(p).lower().startswith("requirements")]
    mans.sort(key=lambda p: (p.count("/"), p))
    chosen += [p for p in mans if not any(d in scanner.SKIP_DIRS for d in p.split("/")[:-1])][:3]
    code = [t for t in blobs if scanner.is_scannable(t["path"]) and not scanner.TEST_RE.search(t["path"])
            and 0 < t.get("size", 0) <= scanner.MAX_FILE_BYTES]
    def rank(t):
        p = t["path"].lower()
        base = os.path.splitext(os.path.basename(p))[0]
        pri = 0 if any(k in base for k in PRIORITY_NAMES) else 1
        src = 0 if p.startswith(("src/", "lib/", "pkg/", "app/")) or "/" not in p else 1
        mcp = 0 if "mcp" in p else 1
        return (mcp, pri, src, p.count("/"), -min(t.get("size", 0), 60000), p)
    code.sort(key=rank)
    for t in code:
        if len(chosen) >= MAX_FILES:
            break
        if t["path"] not in chosen:
            chosen.append(t["path"])
    return paths, chosen


def fetch_file(gh, full_name, ref, path):
    url = f"https://raw.githubusercontent.com/{full_name}/{ref}/" + urllib.parse.quote(path)
    st, _, body = gh._req(url, accept="text/plain")
    if st == 200:
        return body.decode("utf-8", errors="replace")
    st, body = gh.api_raw(f"/repos/{full_name}/contents/" + urllib.parse.quote(path) + "?ref=" + ref)
    if st == 200:
        try:
            j = json.loads(body)
            if j.get("encoding") == "base64":
                return base64.b64decode(j["content"]).decode("utf-8", errors="replace")
        except Exception:
            return None
    return None


def scan_remote(gh, meta):
    full = meta["full_name"]
    branch = meta.get("default_branch") or "main"
    tree_json = gh.api(f"/repos/{full}/git/trees/{urllib.parse.quote(branch)}", {"recursive": "1"})
    ref = tree_json.get("sha") or branch
    paths, chosen = pick_files(tree_json.get("tree", []))
    files, fetched = {}, []
    for p in chosen:
        txt = fetch_file(gh, full, ref, p)
        if txt is not None:
            files[p] = txt; fetched.append(p)
    lic = meta.get("license")
    lic_present = bool(lic and lic.get("spdx_id") and lic.get("spdx_id") != "NOASSERTION") or None
    if lic is None:
        lic_present = False
    card = scanner.scan_files(files, tree_paths=paths, license_present=lic_present, repo_label=full)
    card.update({
        "owner": meta["owner"]["login"], "repo_name": meta["name"], "full_name": full,
        "url": meta["html_url"], "description": meta.get("description"), "stars": meta["stargazers_count"],
        "language": meta.get("language"), "default_branch": branch, "tree_sha": ref,
        "tree_truncated": bool(tree_json.get("truncated")),
        "license": (lic or {}).get("spdx_id"),
        "files_fetched": fetched,
        "method": "static analysis of public repository files via GitHub API",
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    if "_query" in meta:
        card["discovered_via"] = meta["_query"]
    return card


def process(gh, meta):
    full = meta["full_name"]
    out = os.path.join(REPOS_DIR, full.replace("/", "__") + ".json")
    if os.path.exists(out):
        try:
            return json.load(open(out)), None
        except Exception:
            pass
    try:
        card = scan_remote(gh, meta)
    except Exception as e:
        return None, f"{full}: {type(e).__name__}: {e}"
    if card["files_scanned_count"] == 0:
        return None, f"{full}: no scannable source files in supported languages (TS/JS/Python/Go)"
    blob = " ".join([full, meta.get("description") or "", " ".join(meta.get("topics") or [])])
    if not RELEVANT_RE.search(blob) or full.split("/")[1].lower().startswith("awesome"):
        return None, f"{full}: not identifiable as an MCP server or AI agent repo from name/description/topics"
    tmp = out + ".tmp"
    json.dump(card, open(tmp, "w"), indent=2)
    os.replace(tmp, out)
    return card, None


def pct(n, d):
    return round(100.0 * n / d, 1) if d else 0.0


def build_stats(cards):
    n = len(cards)
    grades = {g: 0 for g in ("A+", "A", "B", "C", "D", "F")}
    for c in cards:
        grades[c["grade"]] += 1
    cat_prev = {}
    for cat in scanner.CATEGORIES:
        k = sum(1 for c in cards if any(f["category"] == cat and not f["rule_id"].startswith("GOV-") or
                                        (f["category"] == cat and cat == "governance") for f in c["findings"]))
        cat_prev[cat] = {"label": scanner.CATEGORIES[cat], "repos": k, "pct": pct(k, n)}
    rule_repos = {}
    for c in cards:
        for rid in sorted({f["rule_id"] for f in c["findings"]}):
            rule_repos[rid] = rule_repos.get(rid, 0) + 1
    top_rules = sorted(rule_repos.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    brief = lambda c: {"full_name": c["full_name"], "url": c["url"], "stars": c["stars"], "score": c["score"],
                       "grade": c["grade"], "severity_counts": c["severity_counts"]}
    by_stars = sorted(cards, key=lambda c: (-c["stars"], c["full_name"].lower()))
    cleanest = sorted(cards, key=lambda c: (-c["score"], -c["stars"], c["full_name"].lower()))
    # top 20 highest-starred cleanest: among repos with grade A+/A (fallback: highest scores), by stars
    clean_pool = [c for c in by_stars if c["grade"] in ("A+", "A")] or cleanest
    at_risk = [c for c in by_stars if c["grade"] in ("D", "F") or c["severity_counts"]["critical"] > 0
               or c["severity_counts"]["high"] > 0]
    scores = sorted(c["score"] for c in cards)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner_version": scanner.SCANNER_VERSION,
        "methodology": "Static analysis of up to 12 key source/manifest files per public repository plus repository tree metadata (SECURITY.md, license). Findings are pattern-based review signals, not proof of exploitability. No live endpoints were contacted.",
        "total_scanned": n,
        "grade_distribution": grades,
        "grade_distribution_pct": {g: pct(v, n) for g, v in grades.items()},
        "median_score": scores[n // 2] if n else None,
        "mean_score": round(sum(scores) / n, 1) if n else None,
        "pct_with_critical": pct(sum(1 for c in cards if c["severity_counts"]["critical"] > 0), n),
        "pct_with_high": pct(sum(1 for c in cards if c["severity_counts"]["high"] > 0), n),
        "category_prevalence": cat_prev,
        "rule_prevalence_all": [{"rule_id": r, "title": scanner.RULE_INFO[r]["title"], "category": scanner.RULE_INFO[r]["category"],
                                 "repos": k, "pct": pct(k, n)} for r, k in sorted(rule_repos.items(), key=lambda kv: (-kv[1], kv[0]))],
        "top_10_rules": [{"rule_id": r, "title": scanner.RULE_INFO[r]["title"], "category": scanner.RULE_INFO[r]["category"],
                          "repos": k, "pct": pct(k, n)} for r, k in top_rules],
        "top_20_highest_starred_cleanest": [brief(c) for c in clean_pool[:20]],
        "top_20_highest_starred_at_risk": [brief(c) for c in at_risk[:20]],
    }


def _arg_int(flag, default):
    if flag in sys.argv:
        i = sys.argv.index(flag)
        if i + 1 < len(sys.argv):
            return int(sys.argv[i + 1])
    return default


def main():
    os.makedirs(REPOS_DIR, exist_ok=True)
    excl_dir = os.path.join(DATA, "excluded")
    excluded_keys = set()
    if os.path.isdir(excl_dir):
        for fn in os.listdir(excl_dir):
            if fn.endswith(".json"):
                excluded_keys.add(fn[:-5].replace("__", "/").lower())
    gh = GitHub()
    print("authenticated:", bool(gh.token), flush=True)
    cand_path = os.path.join(DATA, "candidates.json")
    if os.path.exists(cand_path) and "--fresh" not in sys.argv:
        cands = json.load(open(cand_path))
        print("loaded candidates:", len(cands))
    else:
        cands = collect_candidates(gh)
        json.dump(cands, open(cand_path, "w"), indent=1)
        print("candidates collected:", len(cands))
    incremental = "--incremental" in sys.argv or "--add" in sys.argv
    cards, errors = [], []
    if incremental:
        add_n = _arg_int("--add", int(os.environ.get("LITMIQ_ADD", "60")))
        existing_keys = set()
        for fn in sorted(os.listdir(REPOS_DIR)):
            if fn.endswith(".json"):
                c = json.load(open(os.path.join(REPOS_DIR, fn)))
                cards.append(c)
                existing_keys.add(c["full_name"].lower())
        start_n = len(cards)
        pending = [m for m in cands if m["full_name"].lower() not in existing_keys and m["full_name"].lower() not in excluded_keys]
        print(f"incremental mode: existing={start_n} excluded={len(excluded_keys)} pending={len(pending)} add_target={add_n}", flush=True)
        idx = 0
        batch = 24
        added = 0
        while added < add_n and idx < len(pending):
            chunk = pending[idx: idx + batch]
            idx += batch
            with ThreadPoolExecutor(max_workers=6) as ex:
                futs = [ex.submit(process, gh, m) for m in chunk]
                for f in as_completed(futs):
                    card, err = f.result()
                    if card:
                        if added < add_n:
                            cards.append(card)
                            added += 1
                        else:
                            # Remove overshoot file so repos/ matches index.json exactly
                            overshoot = os.path.join(REPOS_DIR, card["full_name"].replace("/", "__") + ".json")
                            if os.path.exists(overshoot):
                                os.remove(overshoot)
                    else:
                        errors.append(err)
            print(f"  progress: added={added}/{add_n} total={len(cards)} skipped={len(errors)} pending_used={idx}/{len(pending)} api_calls={gh.calls}", flush=True)
    else:
        idx = 0
        batch = 24
        while len(cards) < TARGET and idx < len(cands):
            chunk = [m for m in cands[idx: idx + batch] if m["full_name"].lower() not in excluded_keys]
            idx += batch
            with ThreadPoolExecutor(max_workers=6) as ex:
                futs = [ex.submit(process, gh, m) for m in chunk]
                for f in as_completed(futs):
                    card, err = f.result()
                    if card:
                        cards.append(card)
                    else:
                        errors.append(err)
            print(f"  progress: scanned={len(cards)} skipped={len(errors)} candidates_used={idx}/{len(cands)} api_calls={gh.calls}", flush=True)
    cards.sort(key=lambda c: (-c["stars"], c["full_name"].lower()))
    index = []
    for c in cards:
        top = [{"rule_id": f["rule_id"], "severity": f["severity"], "category": f["category"], "file": f["file"],
                "line": f["line"], "title": f["title"]} for f in c["findings"][:5]]
        index.append({"owner": c["owner"], "repo": c["repo_name"], "full_name": c["full_name"], "url": c["url"],
                      "description": c["description"], "stars": c["stars"], "language": c["language"],
                      "score": c["score"], "grade": c["grade"], "severity_counts": c["severity_counts"],
                      "category_counts": c["category_counts"], "top_findings": top,
                      "files_scanned_count": c["files_scanned_count"], "scanned_at": c["scanned_at"]})
    json.dump(index, open(os.path.join(DATA, "index.json"), "w"), indent=2)
    stats = build_stats(cards)
    stats["skipped"] = errors
    json.dump(stats, open(os.path.join(DATA, "benchmark-stats.json"), "w"), indent=2)
    print("DONE total_scanned =", len(cards))
    print(json.dumps({k: stats[k] for k in ("grade_distribution", "pct_with_critical", "pct_with_high", "median_score", "mean_score")}))
    for r in stats["top_10_rules"][:6]:
        print(f"  {r['rule_id']} {r['pct']}% ({r['repos']}) {r['title']}")


if __name__ == "__main__":
    main()
