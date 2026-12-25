#!/usr/bin/env python3
"""Check MCP client configs and dependency manifests on your machine. Standard library only, nothing is sent anywhere.

  litmiq-mcp-scan [FILE ...]     check the given files; without arguments, look for known files in the current directory

Files: mcp.json, .mcp.json, .cursor/mcp.json, .vscode/mcp.json, claude_desktop_config.json, mcp_config.json,
       cline_mcp_settings.json, server.json, package.json, pyproject.toml, requirements*.txt
Options: --fail-on low|medium|high|critical|never (default high), --format text|json
Exit code 1 when a finding is at or above --fail-on. Findings are review signals, not proof of a vulnerability.
Secret values are never printed.
"""
import argparse, json, os, re, sys

try:
    import tomllib
except ImportError:                       # Python 3.9 and 3.10: pyproject.toml is skipped with a note
    tomllib = None

LEVEL = {"low": 0, "medium": 1, "high": 2, "critical": 3}
CONFIG = re.compile(r"(^|/)(\.?mcp|mcp_config|mcp_settings|cline_mcp_settings|claude_desktop_config|mcp-config)\.json$", re.I)
REQS = re.compile(r"(^|/)requirements[^/]*\.txt$", re.I)
SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", "vendor", "__pycache__"}
TOKEN = re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|[sr]k_(live|test)_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abeprs]-[A-Za-z0-9-]{10,}|(AKIA|ASIA)[A-Z0-9]{16}"
                   r"|AIza[A-Za-z0-9_-]{30,}|glpat-[A-Za-z0-9_-]{16,}|ntn_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{5,})|-----BEGIN [A-Z ]*PRIVATE KEY")
SECRET_NAME = re.compile(r"(api[_-]?key|token|secret|passw(or)?d|private[_-]?key|access[_-]?key|authorization|credential)", re.I)
PLACEHOLDER = re.compile(r"(\$\{?[A-Za-z_]|\{\{|<[^>]+>|%[A-Z_]+%|^\s*$|your[_-]|xxx|\.\.\.|change[_-]?me|example|placeholder|replace|insert|redacted|dummy|^(true|false|none|null|\d{1,5})$|^/|^~|^\.\.?/|^(file|env|op|vault|https?|postgres(ql)?|mysql|redis)://)", re.I)
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]{4,})@", re.I)
URL_KEY = re.compile(r"[?&](api[_-]?key|token|access[_-]?token|secret|key)=([^&\s]{8,})", re.I)
PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)
LOCAL = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|host\.docker\.internal)$", re.I)
RUNNERS = {"npx": "npm", "bunx": "npm", "uvx": "PyPI", "pipx": "PyPI"}
VALUE_FLAGS = {"--registry", "--index-url", "--index", "--python", "-p", "--package", "--from", "--with", "-c", "--call", "--cache"}


def strip_jsonc(s):
    """Remove comments and trailing commas outside strings. Line numbers stay the same."""
    out, i, q = [], 0, False
    while i < len(s):
        c = s[i]
        if q:
            out.append(c)
            if c == "\\" and i + 1 < len(s):
                i += 1; out.append(s[i])
            elif c == '"':
                q = False
        elif c == '"':
            q = True; out.append(c)
        elif s.startswith("//", i):
            while i < len(s) and s[i] != "\n":
                i += 1
            continue
        elif s.startswith("/*", i):
            e = s.find("*/", i + 2); e = len(s) if e < 0 else e + 2
            out.append(re.sub(r"[^\n]", " ", s[i:e])); i = e
            continue
        elif c == "," and re.match(r",(\s|//[^\n]*|/\*[\s\S]*?\*/)*[}\]]", s[i:]):
            out.append(" ")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def is_server(x):
    return isinstance(x, dict) and any(isinstance(x.get(k), t) for k, t in (("command", (str, dict, list)), ("url", str), ("serverUrl", str), ("httpUrl", str)))


def servers(d):
    if not isinstance(d, dict):
        return []
    maps = [d.get("mcpServers"), d.get("servers"), d.get("context_servers")]
    if isinstance(d.get("mcp"), dict):
        maps += [d["mcp"].get("servers"), d["mcp"]]
    if isinstance(d.get("projects"), dict):
        maps += [p.get("mcpServers") for p in d["projects"].values() if isinstance(p, dict)]
    return [(str(n), s) for m in maps if isinstance(m, dict) for n, s in m.items() if is_server(s)]


class Report:
    def __init__(self):
        self.items = []

    def add(self, sev, rule, path, text, needle, title, fix):
        i = text.find(needle) if needle else -1
        self.items.append({"severity": sev, "rule_id": rule, "file": path, "line": text.count("\n", 0, i) + 1 if i >= 0 else 1, "title": title, "fix": fix})


def is_secret(name, value):
    if not isinstance(value, str) or PLACEHOLDER.search(value) and not TOKEN.search(value):
        return False
    bare = re.sub(r"^(Bearer|Basic|Token)\s+", "", value, flags=re.I)
    if PLACEHOLDER.search(bare) and not TOKEN.search(bare):
        return False
    return bool(TOKEN.search(value) or (SECRET_NAME.search(name) and len(bare) >= 12 and " " not in bare))


def package_of(cmd, args):
    """-> (ecosystem, package spec) for npx, bunx, uvx, pipx run, npm exec, pnpm dlx, yarn dlx, bun x."""
    c = re.sub(r"\.(cmd|exe)$", "", os.path.basename(cmd.replace("\\", "/")), flags=re.I).lower()
    a = [x for x in args if isinstance(x, str)]
    if c in ("cmd", "sh", "bash") and len(a) > 1 and a[0].lower() in ("/c", "-c"):
        a = " ".join(a[1:]).split(); return package_of(a[0], a[1:]) if a else None
    eco = RUNNERS.get(c)
    if c == "pipx":
        if a[:1] != ["run"]:
            return None
        a = a[1:]
    elif c in ("npm", "pnpm", "yarn", "bun"):
        if a[:1] not in (["exec"], ["x"], ["dlx"]):
            return None
        eco, a = "npm", a[1:]
    if not eco:
        return None
    for i, x in enumerate(a):
        if x in ("--from", "--package", "-p", "--spec") and i + 1 < len(a):
            return eco, a[i + 1]
        m = re.match(r"--(from|package|spec)=(.+)", x)
        if m:
            return eco, m.group(2)
    i = 0
    while i < len(a):
        if a[i] in VALUE_FLAGS:
            i += 2; continue
        if not a[i].startswith("-"):
            return eco, a[i]
        i += 1
    return None


def pinned(eco, spec):
    if re.match(r"^(\.{0,2}/|~/|file:|[A-Za-z]:\\)", spec) or spec == ".":
        return True
    if re.match(r"^(git\+|github:|https?://)", spec):
        return bool(re.search(r"[@#][0-9a-f]{40}\b", spec))
    if eco == "npm":
        v = spec.rsplit("@", 1)[1] if "@" in spec[1:] else ""
        return bool(re.match(r"^\d+\.\d+\.\d+", v))
    return bool(re.search(r"(==|@)\d+(\.\d+)+", spec))


def check_config(path, text, r):
    try:
        data = json.loads(strip_jsonc(text.lstrip("\ufeff")))
    except ValueError as e:
        r.add("medium", "MCP-CFG-000", path, text, None, f"Not valid JSON, so it was not checked ({str(e)[:80]})", "Fix the JSON syntax.")
        return
    for name, s in servers(data):
        cmd, args = s.get("command"), s.get("args") if isinstance(s.get("args"), list) else []
        if isinstance(cmd, dict):
            args, cmd = cmd.get("args") or [], cmd.get("path") or ""
        if isinstance(cmd, list):
            cmd, args = (cmd[0] if cmd else ""), cmd[1:] + args
        cmd = cmd if isinstance(cmd, str) else ""
        args = [x for x in args if isinstance(x, str)]
        url = next((s[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(s.get(k), str)), "")
        line = " ".join([cmd] + args)
        A = lambda sev, rule, needle, title, fix: r.add(sev, rule, path, text, needle, f'Server "{name}": {title}', fix)

        for box in ("env", "headers"):
            for k, v in (s.get(box) or {}).items() if isinstance(s.get(box), dict) else []:
                if is_secret(k, v):
                    A("critical", "MCP-CFG-001", f'"{k}"', f"{box} value {k} looks like a real secret in plain text", "Move it to an environment variable or your client's input prompt, then rotate the secret if the file was ever committed.")
        prev = ""
        for x in args + ([url] if url else []):
            m = re.match(r"--?([\w-]+)=(.+)$", x)
            up, uk = URL_PASSWORD.search(x), URL_KEY.search(x)
            if TOKEN.search(x) or (m and is_secret(m.group(1), m.group(2))) or (prev.startswith("-") and is_secret(prev, x)) \
                    or (up and not PLACEHOLDER.search(up.group(1))) or (uk and not PLACEHOLDER.search(uk.group(2))):
                A("critical", "MCP-CFG-001", json.dumps(x)[1:-1], "an argument or URL contains what looks like a secret", "Pass secrets through environment variables. Arguments and URLs end up in process lists and logs.")
            prev = x

        host = re.match(r"^http://(\[[^\]]+\]|[^/:?#]+)", url, re.I)
        if host and not LOCAL.match(host.group(1)):
            A("high", "MCP-CFG-002", url, "remote server over plain http", "Use https. Requests, results and tokens can be read or changed on the way.")
        if PIPE_SHELL.search(line):
            A("critical", "MCP-CFG-003", None if not args else json.dumps(args[-1])[1:-1], "downloads a script and pipes it to a shell", "Install a pinned release instead, and review the script first.")
        pk = package_of(cmd, args)
        if pk and not PLACEHOLDER.search(pk[1]) and not pinned(*pk):
            A("medium", "MCP-CFG-004", pk[1], f"runs {pk[1]} without an exact version", "Pin an exact version, so that a new release cannot change what runs on your machine without a review.")
        if re.search(r"(^|/)(docker|podman)(\.exe)?$", cmd, re.I):
            if "--privileged" in args or "docker.sock" in line:
                A("high", "MCP-CFG-005", "docker.sock" if "docker.sock" in line else "--privileged", "container has control over the host", "Remove --privileged and the Docker socket mount.")
            if re.search(r"(^|\s)(-v\s+|--volume[=\s]+)/:", line) or re.search(r"(source|src)=/(,|\s|$)", line):
                A("high", "MCP-CFG-005", None, "container mounts the whole disk of the host", "Mount only the folder the server needs, read-only if possible.")
        if "server-filesystem" in line and any(x in ("/", "~", "$HOME", "${HOME}", "C:\\", "C:/") or re.match(r"^/(home|Users)/[^/]+/?$", x) for x in args):
            A("high", "MCP-CFG-006", None, "filesystem server can reach a whole home folder or disk", "List only the project folders the assistant needs.")
        for k in ("autoApprove", "alwaysAllow"):
            if isinstance(s.get(k), list) and "*" in s[k]:
                A("high", "MCP-CFG-007", f'"{k}"', "every tool call is approved automatically", "Approve single read-only tools by name, and keep a prompt for the rest.")


GIT_DEP = re.compile(r"(git\+|github:|git://|^https?://)", re.I)


def check_manifest(path, text, r):
    base = os.path.basename(path).lower()
    deps, eco = [], "PyPI"
    if base == "package.json":
        eco = "npm"
        try:
            d = json.loads(text)
        except ValueError:
            return r.add("medium", "MCP-DEP-000", path, text, None, "Not valid JSON, so it was not checked", "Fix the JSON syntax.")
        if not isinstance(d, dict):
            return
        for k in ("dependencies", "optionalDependencies"):
            deps += [(n, v) for n, v in (d.get(k) or {}).items() if isinstance(v, str)] if isinstance(d.get(k), dict) else []
        for k in ("preinstall", "install", "postinstall", "prepare"):
            v = (d.get("scripts") or {}).get(k) if isinstance(d.get("scripts"), dict) else None
            if isinstance(v, str) and PIPE_SHELL.search(v):
                r.add("critical", "MCP-DEP-003", path, text, f'"{k}"', f"{k} script downloads code and pipes it to a shell", "Remove it. Everybody who installs the package runs that script.")
    elif base == "pyproject.toml":
        if tomllib is None:
            return print(f"note: {path} skipped, reading TOML needs Python 3.11 or newer", file=sys.stderr)
        try:
            d = tomllib.loads(text)
        except ValueError:
            return r.add("medium", "MCP-DEP-000", path, text, None, "Not valid TOML, so it was not checked", "Fix the TOML syntax.")
        lines = (d.get("project") or {}).get("dependencies") or []
        deps += [split_req(x) for x in lines if isinstance(x, str)]
        for n, v in (((d.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).items():
            if n.lower() != "python" and isinstance(v, str):
                deps.append((n, v))
    else:
        deps += [split_req(x.split(" #")[0]) for x in text.splitlines() if x.strip() and not x.lstrip().startswith(("#", "-"))]
    for n, v in deps:
        v = v.strip()
        if GIT_DEP.search(v):
            if not re.search(r"[@#][0-9a-f]{40}\b", v) and not re.search(r"\.(whl|tgz|tar\.gz|zip)(#|$)", v):
                r.add("medium", "MCP-DEP-002", path, text, n, f"{n} is installed from a repository without a fixed commit", "Add the full commit hash, or use a published release.")
        elif v in ("", "*", "latest", "x"):
            r.add("low", "MCP-DEP-001", path, text, n, f"{n} accepts any version", "Set a version range and commit a lockfile.")


def split_req(line):
    line = line.split(";")[0].strip()
    m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*(@\s*)?(.*)$", line)
    return (m.group(1), m.group(4)) if m and not re.match(r"(git\+|https?://)", line) else (line.split("/")[-1][:60], line)


def kind(path):
    p = path.replace("\\", "/"); b = os.path.basename(p).lower()
    if CONFIG.search(p) or b == "server.json":
        return check_config
    return check_manifest if b in ("package.json", "pyproject.toml") or REQS.search(p) else None


def discover(root="."):
    out = []
    for d, ds, fs in os.walk(root):
        ds[:] = [x for x in ds if x not in SKIP]
        out += [os.path.normpath(os.path.join(d, f)) for f in fs if kind(os.path.join(d, f))]
    return sorted(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="litmiq-mcp-scan", description="Check MCP configs and dependency manifests locally.")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--fail-on", choices=[*LEVEL, "never"], default="high")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    a = ap.parse_args(argv)
    r, n = Report(), 0
    for p in a.files or discover():
        fn = kind(p)
        if not fn:
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                text = f.read(2_000_001)
        except OSError as e:
            print(f"note: {p} not read ({type(e).__name__})", file=sys.stderr); continue
        if len(text) > 2_000_000:
            print(f"note: {p} skipped, larger than 2 MB", file=sys.stderr); continue
        n += 1; fn(p.replace("\\", "/"), text, r)
    r.items.sort(key=lambda x: (-LEVEL[x["severity"]], x["file"], x["line"]))
    fail = a.fail_on != "never" and any(LEVEL[x["severity"]] >= LEVEL[a.fail_on] for x in r.items)
    if a.format == "json":
        print(json.dumps({"files": n, "failed": fail, "findings": r.items}, indent=2))
    else:
        for x in r.items:
            print(f"{x['file']}:{x['line']}: [{x['severity']}] {x['rule_id']} {x['title']}\n    Fix: {x['fix']}")
        print(f"Litmiq: {n} file(s) checked, {len(r.items)} finding(s)" + (f", at least one at or above {a.fail_on}" if fail else "") + ". Review signals, not proof of a vulnerability.")
    return 1 if fail else 0


def cli():
    sys.exit(main())


if __name__ == "__main__":
    cli()
