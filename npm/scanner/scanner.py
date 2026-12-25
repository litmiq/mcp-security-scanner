#!/usr/bin/env python3
"""Litmiq Agent & MCP Security Scanner.

Deterministic STATIC analysis of MCP server / AI agent source code
(TypeScript, JavaScript, Python, Go) plus repo governance files.
Never executes code and never contacts third-party live endpoints.

Findings are pattern-based signals for human review, not proof of exploitability.
"""
import json, os, re

SCANNER_VERSION = "1.1.1"

CATEGORIES = {
    "execution": "Command / Code Execution Risk",
    "prompt_injection": "Prompt Injection & Tool-Input Surface",
    "secrets": "Credential & Secret Exposure",
    "access": "Unrestricted File / Network / SSRF & Auth Risk",
    "deprecated_models": "Retired Model References",
    "governance": "Supply-Chain & Governance Hygiene",
}
SEV_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1}
RULE_CAP = {20: 40, 10: 25, 4: 12, 1: 4}  # max deduction per rule, keyed by top severity weight
CATEGORY_CAP = 45
GRADE_BANDS = [("A+", 95), ("A", 88), ("B", 78), ("C", 65), ("D", 50), ("F", 0)]

CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".py", ".go")
JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
SKIP_DIRS = {"node_modules", "dist", "build", "vendor", ".git", "coverage", "__pycache__",
             ".venv", "venv", "site-packages", ".next", "out", "target", "third_party"}
TEST_RE = re.compile(r"(^|/)(tests?|__tests__|specs?|e2e|fixtures?)(/|$)|[._-](test|spec)\.[a-z]+$|_test\.go$", re.I)
MAX_FILE_BYTES = 400_000
JS, PY, GO = "js", "py", "go"

# (id, category, severity, lang or None, regex, title, fix)
RULES = [
    ("EXEC-001", "execution", "high", JS, re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"),
     "Shell command built with exec()/execSync() from a dynamic value",
     "Use execFile()/spawn() with an argument array and no shell, and validate or allowlist every dynamic argument."),
    ("EXEC-002", "execution", "medium", JS, re.compile(r"(?:require\(\s*[\"'](?:node:)?child_process[\"']\s*\)|from\s+[\"'](?:node:)?child_process[\"'])"),
     "Uses child_process (command execution surface)",
     "Confirm commands and arguments are fixed or strictly allowlisted; never pass tool input to a shell."),
    ("EXEC-003", "execution", "high", JS, re.compile(r"\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true"),
     "spawn() invoked with shell: true",
     "Remove shell: true and pass arguments as an array so input cannot be interpreted by a shell."),
    ("EXEC-004", "execution", "high", PY, re.compile(r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\([^)]*shell\s*=\s*True"),
     "subprocess called with shell=True",
     "Pass an argument list with shell=False and validate each argument; never interpolate tool input into a shell string."),
    ("EXEC-005", "execution", "medium", PY, re.compile(r"^\s*(?:import\s+subprocess|from\s+subprocess\s+import)"),
     "Imports subprocess (command execution surface)",
     "Confirm commands and arguments are fixed or strictly allowlisted before execution."),
    ("EXEC-006", "execution", "high", PY, re.compile(r"\bos\.(?:system|popen)\s*\("),
     "os.system()/os.popen() runs a shell command",
     "Replace with subprocess.run([...], shell=False) and validate arguments."),
    ("EXEC-007", "execution", "high", None, re.compile(r"(?<![\w.])eval\s*\(\s*(?![\"'`][^\"'`]*[\"'`]\s*\))"),
     "eval() on a dynamic expression (code execution)",
     "Remove eval(); use JSON.parse / ast.literal_eval or an explicit parser for untrusted data."),
    ("EXEC-008", "execution", "high", JS, re.compile(r"\bnew\s+Function\s*\("),
     "new Function() compiles code at runtime",
     "Remove dynamic code generation; use a safe expression evaluator with an allowlist."),
    ("EXEC-009", "execution", "medium", PY, re.compile(r"(?<![\w.])exec\s*\(\s*(?![\"'][^\"']*[\"']\s*\))"),
     "exec() executes a dynamic string",
     "Remove exec(); dispatch to explicit, allowlisted functions instead."),
    ("EXEC-010", "execution", "high", GO, re.compile(r"exec\.Command\(\s*\"(?:sh|bash|zsh|cmd|powershell)\"\s*,\s*\"-c\"|exec\.Command\(\s*[a-zA-Z_]"),
     "Go exec.Command runs a shell or a non-literal program",
     "Call exec.Command with a fixed program and separate, validated arguments; do not invoke sh -c."),
    ("PI-001", "prompt_injection", "medium", None, re.compile(r"(?i)(?:system_?prompt|system_?message|system_?instruction)\b[^\n]{0,80}(?:\$\{[^}]+\}|\+\s*[A-Za-z_(]|\{[A-Za-z_][\w.\[\]'\"]*\}|\.format\(|%\s*\()"),
     "Dynamic value interpolated into a system prompt / instructions",
     "Keep system instructions static; pass external content in a clearly delimited user or tool message and treat it as untrusted data."),
    ("PI-002", "prompt_injection", "medium", None, re.compile(r"(?i)description\s*[:=]\s*(?:f[\"'][^\"']*\{|`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+\s*[A-Za-z_])"),
     "Tool description built dynamically from a runtime value",
     "Use static tool descriptions; tool metadata is read by the model and can carry injected instructions."),
    ("PI-003", "prompt_injection", "medium", None, re.compile(r"(?i)\b(?:register_?tool|add_?tool|registerTool|addTool)\s*\(\s*[a-z_]\w*\s*[,)]"),
     "Tool registered dynamically from a runtime variable",
     "Register a fixed tool set and validate every tool definition against a strict JSON schema before exposing it."),
    ("SEC-001", "secrets", "critical", None, re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35}|sk_live_[A-Za-z0-9]{20,})"),
     "Hardcoded credential / API key pattern",
     "Revoke and rotate the exposed credential, remove it from git history, and load secrets from environment variables or a secret manager."),
    ("SEC-002", "secrets", "high", None, re.compile(r"(?:(?:console\.(?:log|info|debug|error)|logger?\.\w+|logging\.\w+|print)\s*\([^\n)]*\b(?:process\.env\s*\)|os\.environ\s*\)|os\.environ\s*,|dict\(os\.environ))|JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(?:dict\()?os\.environ\s*\)"),
     "Entire environment (process.env / os.environ) logged or serialized",
     "Never log or return the full environment; log only named, non-secret variables and redact secrets."),
    ("SEC-003", "secrets", "medium", None, re.compile(r"\benv\s*[:=]\s*(?:\{\s*\.\.\.\s*process\.env|process\.env\s*[,}]|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|os\.environ\s*[,}])"),
     "Wildcard environment forwarding to a child process / server config",
     "Forward only the specific environment variables the child process needs."),
    ("SEC-004", "secrets", "medium", None, re.compile(r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{24,}[\"']"),
     "Possible hardcoded secret assigned to a key/token/password field",
     "Move secrets to environment variables or a secret manager and rotate any committed value."),
    ("ACC-001", "access", "medium", JS, re.compile(r"(?:readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|createWriteStream|unlink(?:Sync)?)\s*\(\s*(?:path\.(?:join|resolve)\([^)]*)?(?:args|params|input|request|req|arguments)\b"),
     "Filesystem operation uses a tool/request-supplied path",
     "Resolve the path and enforce that it stays inside an allowed root directory; reject '..' segments and symlinks escaping the root."),
    ("ACC-002", "access", "medium", PY, re.compile(r"(?<![\w.])open\s*\(\s*(?:os\.path\.join\([^)]*,\s*)?(?:path|file_?path|filename|args\.|params\.|arguments\.)\b"),
     "open() uses a variable path that may come from tool input",
     "Normalize with os.path.realpath and verify the result is within an allowed base directory before opening."),
    ("ACC-003", "access", "medium", None, re.compile(r"(?:\bfetch|axios(?:\.\w+)?|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|http\.Get|urlopen)\s*\(\s*(?:f?[\"'][^\"']*[\"']\s*\+\s*)?(?:url|uri|endpoint|args\.url|params\.url|input\.url|arguments\.url|target_?url)\b\s*[,)]"),
     "Outbound HTTP request to a caller-supplied URL (SSRF surface)",
     "Validate URLs against an allowlist of schemes and hosts, and block private, loopback and link-local addresses."),
    ("ACC-004", "access", "high", None, re.compile(r"[\"']0\.0\.0\.0[\"']|host\s*[:=]\s*[\"']0\.0\.0\.0|--host[= ]0\.0\.0\.0"),
     "HTTP/SSE server bound to all interfaces (0.0.0.0)",
     "Bind to 127.0.0.1 by default for local servers, and require authentication plus origin validation for any network-exposed MCP endpoint."),
    ("ACC-005", "access", "medium", None, re.compile(r"(?i)Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']\*[\"']|origin\s*:\s*[\"']\*[\"']|allow_origins\s*=\s*\[\s*[\"']\*[\"']"),
     "CORS allows any origin (*)",
     "Restrict allowed origins to known clients; wildcard CORS on a local MCP server widens browser-based access."),
    ("MOD-001", "deprecated_models", "low", None, re.compile(r"[\"'`](?:gpt-3\.5-turbo(?:-\d{4}|-16k|-instruct|-0125|-1106)*|gpt-4-turbo(?:-preview|-\d{4}-preview)?|gpt-4-(?:0314|0613|1106-preview|0125-preview)|gpt-4o(?:-\d{4}-\d{2}-\d{2})?|gpt-4\.1(?:-mini|-nano)?(?:-\d{4}-\d{2}-\d{2})?|text-davinci-00[23]|claude-3-5-sonnet-20240620|claude-3-opus-20240229|claude-3-sonnet-20240229|claude-3-haiku-20240307|claude-2(?:\.[01])?|claude-instant-1(?:\.\d)?)[\"'`]"),
     "Hardcoded model identifier flagged as deprecated / retirement-risk",
     "Check the provider's deprecation schedule and move the model name into configuration so it can be upgraded without code changes."),
]

RULE_INFO = {r[0]: {"category": r[1], "severity": r[2], "title": r[5], "fix": r[6]} for r in RULES}
RULE_INFO.update({
    "ACC-006": {"category": "access", "severity": "high",
                "title": "Network MCP transport (HTTP/SSE) with no authentication logic found in scanned files",
                "fix": "Require authentication (OAuth or bearer token) on HTTP/SSE MCP endpoints and validate the Origin header."},
    "GOV-001": {"category": "governance", "severity": "low", "title": "No SECURITY.md vulnerability disclosure policy",
                "fix": "Add a SECURITY.md describing how to report vulnerabilities privately."},
    "GOV-002": {"category": "governance", "severity": "low", "title": "No license detected",
                "fix": "Add an OSI-approved LICENSE file so users can legally adopt the project."},
    "GOV-003": {"category": "governance", "severity": "medium", "title": "MCP SDK dependency unpinned ('*' or 'latest')",
                "fix": "Pin the MCP SDK to a specific version or compatible range and commit a lockfile."},
})

AUTH_RE = re.compile(r"(?i)\b(?:authorization|bearer|oauth|authenticate|require_?auth|auth_?middleware|verify_?token|x-api-key|jwt)\b")
HTTP_TRANSPORT_RE = re.compile(r"(?i)(?:StreamableHTTPServerTransport|SSEServerTransport|streamable[-_]http|\.sse_app\(|transport\s*[:=]\s*[\"'](?:sse|http|streamable-http)[\"']|run\(\s*transport\s*=\s*[\"'](?:sse|streamable-http|http))")
PLACEHOLDER_RE = re.compile(r"(?i)(?:your|example|xxxx|placeholder|dummy|sample|fake|\.\.\.|<|\$\{|process\.env|os\.environ|abc123|1234567890)")
LANG_OF = {e: JS for e in JS_EXT}
LANG_OF[".py"] = PY
LANG_OF[".go"] = GO

UNPINNED_RES = [
    re.compile(r"[\"'](@modelcontextprotocol/[\w\-]+|fastmcp|mcp)[\"']\s*:\s*[\"'](?:\*|latest)[\"']"),
    re.compile(r"(?i)^\s*[\"']?(mcp|fastmcp)(?:\[[^\]]*\])?[\"']?\s*(?:[=<>~^]*\s*)?[\"']?(?:\*|latest)[\"']?\s*,?\s*$"),
]



# ---- v1.1.1 false-positive guards (Dec 24 2026) ----
# ACC-004: "0.0.0.0" that is only compared, listed in a guard/classification set, or used as a
# dict key is not a bind. Real binds (host = "0.0.0.0", listen(..., "0.0.0.0"), default="0.0.0.0") stay flagged.
ACC004_NOT_BIND_RES = [
    re.compile(r"(?:===|!==|==|!=)\s*[\"']0\.0\.0\.0[\"']"),
    re.compile(r"[\"']0\.0\.0\.0[\"']\s*(?:===|!==|==|!=)"),
    re.compile(r"\b(?:in|not\s+in)\s*[\(\[\{][^\)\]\}]*[\"']0\.0\.0\.0[\"']"),
    re.compile(r"\.(?:has|includes|contains)\s*\(\s*[\"']?0\.0\.0\.0"),
    re.compile(r"\b(?:frozenset|set|Set)\s*\(\s*[\[\{][^\)\]\}]*[\"']0\.0\.0\.0[\"']"),
    re.compile(r"\{[^}]*[\"']0\.0\.0\.0[\"']\s*:"),
]


def acc004_not_bind(line):
    return any(rx.search(line) for rx in ACC004_NOT_BIND_RES)


# ACC-006: a client-side record that describes a remote MCP server (a "type"/"transport" field
# next to the server "url") or a client transport import is not a server listening on HTTP/SSE.
CLIENT_TRANSPORT_IMPORT_RE = re.compile(r"mcp[./]client[./](?:streamable_http|sse)|client/streamableHttp|StreamableHTTPClientTransport|SSEClientTransport")
CLIENT_RECORD_FIELD_RE = re.compile(r"[\"']?(?:type|transport|transportType|transport_type)[\"']?\s*[:=]\s*[\"'](?:streamable[-_]http|sse|http)[\"']\s*,?\s*$")
CLIENT_RECORD_URL_RE = re.compile(r"[\"']?(?:url|server_?url|endpoint|uri)[\"']?\s*[:=]\s*\S")
BARE_STRING_RE = re.compile(r"^[\"'][^\"']*\s[^\"']*[\"']\s*[,)]?\s*$")  # quoted prose (contains whitespace), e.g. an assertion message
CLIENT_ASSERT_RE = re.compile(r"(?:===|==|!==|!=)\s*['\"](?:streamable[-_]http|sse|http)['\"]|['\"](?:streamable[-_]http|sse|http)['\"]\s*(?:===|==|!==|!=)|streamable_?http_client\s*\(")


def acc006_client_side(lines, i):
    """lines: file lines, i: 0-based index of the matched line."""
    line = lines[i]
    if CLIENT_TRANSPORT_IMPORT_RE.search(line):
        return True
    if CLIENT_ASSERT_RE.search(line):
        return True
    if BARE_STRING_RE.match(line.strip()):  # assertion message or prose string, not a transport setup
        return True
    if CLIENT_RECORD_FIELD_RE.search(line.strip()):
        lo, hi = max(0, i - 3), min(len(lines), i + 4)
        for j in range(lo, hi):
            if j != i and CLIENT_RECORD_URL_RE.search(lines[j].strip()):
                return True
    return False


# ACC-003: fetch(url) where url is built in the same file from a fixed base (a literal URL, a
# constant holding one, or an env var with a literal default) is not a caller-supplied URL.
ACC003_ARG_RE = re.compile(r"(?:\bfetch|axios(?:\.\w+)?|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|http\.Get|urlopen)\s*\(\s*(?:f?[\"'][^\"']*[\"']\s*\+\s*)?(url|uri|endpoint|target_?url)\b")
FIXED_BASE_RES = [
    re.compile(r"=\s*\(?\s*[\"']https?://"),
    re.compile(r"=\s*\(?\s*(?:process\.env(?:\.\w+|\[[\"']\w+[\"']\])|os\.environ\.get\([^)]*\)|os\.getenv\([^)]*\)|os\.environ\[[^\]]*\])\s*(?:\|\||,|\?\?)\s*[\"']https?://"),
    re.compile(r"[:=]\s*[\"']https?://"),  # object literal / config default such as { baseUrl: "https://api.example.com" }
]
TAINTED_RE = re.compile(r"\b(?:args|params|arguments|input|request|req|payload|body|options|opts)\b\s*(?:\.|\[)(?!\s*(?:path|searchParams)\b)")


def _name_has_fixed_base(name, text):
    for m in re.finditer(r"\b" + re.escape(name) + r"\b\s*[:=][^\n]*", text):
        seg = m.group(0)
        if any(rx.search(seg) for rx in FIXED_BASE_RES):
            return True
    return False


def _rhs_fixed(rhs, text, depth=0):
    rhs = rhs.strip()
    if TAINTED_RE.search(rhs):
        return False
    if re.match(r"f?[\"']https?://", rhs):
        return True
    m = re.match(r"new\s+URL\s*\(\s*(?:[\"']https?://|`https?://)", rhs)
    if m:
        return True
    m = re.match(r"new\s+URL\s*\(\s*(?:`\$\{\s*)?(?:this\.)?([A-Za-z_]\w*)", rhs)
    if m and depth < 2:
        return _name_has_fixed_base(m.group(1), text)
    m = re.match(r"\[\s*(?:this\.)?([A-Za-z_]\w*)", rhs)  # [this.baseUrl, ...parts].join("/")
    if m and depth < 2:
        return _name_has_fixed_base(m.group(1), text)
    m = re.match(r"f?[\"']\{(\w+)\}", rhs)  # f"{BASE}/..."
    if m and depth < 2:
        return _name_has_fixed_base(m.group(1), text)
    m = re.match(r"(?:this\.)?([A-Za-z_]\w*)\s*(?:\+|$)\s*$", rhs)
    if m and depth < 2:
        return _name_has_fixed_base(m.group(1), text)
    m = re.match(r"(?:this\.)?([A-Z][A-Z0-9_]*)\b", rhs)
    if m and depth < 2:
        return _name_has_fixed_base(m.group(1), text)
    return False


def acc003_fixed_target(lines, i, line, text):
    m = ACC003_ARG_RE.search(line)
    if not m:
        return False
    ident = m.group(1)
    assign = re.compile(r"\b" + re.escape(ident) + r"\s*=\s*(?!=)(.+)")
    for j in range(i - 1, -1, -1):  # nearest earlier assignment in the same file
        a = assign.search(lines[j])
        if a and not lines[j].strip().startswith(("//", "#", "*")):
            return _rhs_fixed(a.group(1), text)
    # no local assignment: the name may be a module constant or a parameter; only a fixed module constant clears it
    return _name_has_fixed_base(ident.upper(), text) if ident.islower() and _name_has_fixed_base(ident.upper(), text) else False

def grade_for(score):
    for g, lo in GRADE_BANDS:
        if score >= lo:
            return g
    return "F"


def is_scannable(path):
    p = path.replace("\\", "/")
    if any(d in SKIP_DIRS for d in p.split("/")[:-1]):
        return False
    if not p.lower().endswith(CODE_EXT) or p.endswith((".min.js", ".d.ts", ".bundle.js")):
        return False
    return True


def _is_comment(line):
    return line.strip().startswith(("//", "#", "*", "/*"))


def sanitize(line, limit=160):
    s = line.strip()
    s = re.sub(r"\b(sk-(?:proj-|ant-)?|ghp_|github_pat_|AKIA|xox[baprs]-|AIza|sk_live_)[A-Za-z0-9_\-]+",
               lambda m: m.group(1) + "***REDACTED***", s)
    s = re.sub(r"(?i)((?:api[_-]?key|secret|token|password)\s*[:=]\s*[\"'])[^\"']{8,}([\"'])", r"\1***REDACTED***\2", s)
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s[:limit] + ("..." if len(s) > limit else "")


def _finding(rid, path, line_no, line, sev=None, in_test=False):
    info = RULE_INFO[rid]
    return {"rule_id": rid, "category": info["category"], "severity": sev or info["severity"], "file": path,
            "line": line_no, "snippet": sanitize(line) if line is not None else None,
            "title": info["title"], "fix": info["fix"], "in_test": in_test}


def scan_files(files, tree_paths=None, license_present=None, repo_label=None):
    """files: {path: text}. tree_paths: full repo file list (governance). Returns scorecard dict."""
    findings = []
    paths_all = [p.replace("\\", "/") for p in (tree_paths if tree_paths is not None else files.keys())]
    code = {p.replace("\\", "/"): t for p, t in files.items() if is_scannable(p) and isinstance(t, str)}
    scanned, auth_seen, http_hits = [], False, []
    for path in sorted(code):
        text = code[path]
        if len(text) > MAX_FILE_BYTES or "\x00" in text[:2000]:
            continue
        lang = LANG_OF.get(os.path.splitext(path)[1].lower())
        is_test = bool(TEST_RE.search(path))
        scanned.append(path)
        if AUTH_RE.search(text):
            auth_seen = True
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if len(line) > 2000 or _is_comment(line):
                continue
            if not is_test and HTTP_TRANSPORT_RE.search(line) and not acc006_client_side(lines, i - 1):
                http_hits.append((path, i, line))
            for rid, cat, sev, langs, rx, title, fix in RULES:
                if langs and langs != lang:
                    continue
                if not rx.search(line):
                    continue
                if rid in ("SEC-001", "SEC-004") and PLACEHOLDER_RE.search(line):
                    continue
                if rid == "ACC-004" and is_test:
                    continue
                if rid == "ACC-004" and acc004_not_bind(line):
                    continue
                if rid == "ACC-003" and acc003_fixed_target(lines, i - 1, line, text):
                    continue
                sev_eff = "medium" if (is_test and sev in ("critical", "high")) else sev
                findings.append(_finding(rid, path, i, line, sev_eff, is_test))
    seen, uniq = set(), []
    for f in findings:
        k = (f["rule_id"], f["file"], f["line"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    findings = uniq
    if not http_hits:
        for f in findings:
            if f["rule_id"] == "ACC-004":
                f["severity"] = "low"
                f["title"] = "Service bound to all interfaces (0.0.0.0)"
    if http_hits and not auth_seen:
        p, i, line = http_hits[0]
        findings.append(_finding("ACC-006", p, i, line))
    lower = [p.lower() for p in paths_all]
    has_sec = any(os.path.basename(p).startswith("security.") or os.path.basename(p) == "security" for p in lower)
    if license_present is None:
        has_lic = any(re.match(r"^(licen[cs]e|copying|unlicense)(\..*)?$", os.path.basename(p))
                      for p in lower if "/" not in p)
    else:
        has_lic = bool(license_present)
    if not has_sec:
        findings.append(_finding("GOV-001", None, None, None))
    if not has_lic:
        findings.append(_finding("GOV-002", None, None, None))
    for path in sorted(files):
        bn = os.path.basename(path).lower()
        if bn in ("package.json", "pyproject.toml", "setup.py", "setup.cfg") or bn.startswith("requirements"):
            text = files[path]
            if not isinstance(text, str):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if any(rx.search(line) for rx in UNPINNED_RES):
                    findings.append(_finding("GOV-003", path.replace("\\", "/"), i, line))
    cat_rule = {}
    for f in findings:
        cat_rule.setdefault((f["category"], f["rule_id"]), []).append(SEV_WEIGHT[f["severity"]])
    cat_ded = {}
    for (cat, rid), ws in cat_rule.items():
        ws.sort(reverse=True)
        d = ws[0] + 0.25 * sum(ws[1:])
        cat_ded[cat] = cat_ded.get(cat, 0) + min(d, RULE_CAP[ws[0]])
    deductions = {c: round(min(cat_ded.get(c, 0), CATEGORY_CAP), 2) for c in CATEGORIES}
    score = int(max(0, round(100 - sum(deductions.values()))))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_order[f["severity"]], f["rule_id"], f["file"] or "", f["line"] or 0))
    return {
        "scanner_version": SCANNER_VERSION,
        "repo": repo_label,
        "score": score,
        "grade": grade_for(score),
        "severity_counts": {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")},
        "category_counts": {c: sum(1 for f in findings if f["category"] == c) for c in CATEGORIES},
        "category_deductions": deductions,
        "files_scanned": scanned,
        "files_scanned_count": len(scanned),
        "findings_count": len(findings),
        "findings": findings,
    }


def scan_directory(root):
    files, tree = {}, []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            tree.append(rel)
            bn = fn.lower()
            if is_scannable(rel) or bn in ("package.json", "pyproject.toml", "setup.py", "setup.cfg") or bn.startswith("requirements"):
                try:
                    if os.path.getsize(full) <= MAX_FILE_BYTES and not os.path.islink(full):
                        with open(full, "r", encoding="utf-8", errors="replace") as fh:
                            files[rel] = fh.read()
                except OSError:
                    pass
    return scan_files(files, tree_paths=tree, repo_label=os.path.abspath(root))


if __name__ == "__main__":
    import sys
    print(json.dumps(scan_directory(sys.argv[1] if len(sys.argv) > 1 else "."), indent=2))
