#!/usr/bin/env python3
"""litmiq inventory: show the MCP servers set up on this computer, and send that list to a company workspace when the person says yes.
Standard library only. Same rules and same report as npm/lib/inventory-core.js; tests/inventory compares both.

Rules this file must keep:
  * Only the fields built in describe() ever leave the computer. Nothing is copied through from a config file.
  * Values of env, headers, auth and arguments are never part of the report. They are only looked at here to set yes/no flags.
  * No host name, user name, file path or file content is reported.
"""
import argparse, hashlib, json, os, re, secrets, subprocess, sys, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

SCHEMA, REMOVED = 1, "[removed]"
HOST, DOCS = "https://app.litmiq.com", "https://litmiq.com/inventory#what-is-sent"
A = re.ASCII
TOKEN = re.compile(r"(\b(sk-[A-Za-z0-9_-]{16,}|[sr]k_(live|test)_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{20,}|ntn_[A-Za-z0-9]{20,}|secret_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|hf_[A-Za-z0-9]{20,}|lin_api_[A-Za-z0-9]{20,}|lqi_[a-f0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}|dop_v1_[a-f0-9]{20,}|fc-[a-f0-9]{20,}|tvly-[A-Za-z0-9-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{5,}))|-----BEGIN [A-Z ]*PRIVATE KEY", A)
SECRET_NAME = re.compile(r"(api[_-]?key|token|secret|passw(or)?d|passwd|pwd|private[_-]?key|access[_-]?key|authorization|credential|cookie|(^|[_-])(pat|key|auth)($|[_-]))", re.I | A)
REFERENCE = re.compile(r"\$\{[^}]+\}|^\$[A-Za-z_]\w*$|^%[^%]+%$|\{env:[^}]+\}|^(op|vault|file|env)://|\{\{[^}]+\}\}", A)
PLACEHOLDER = re.compile(r"^<.*>$|^(your|my|insert|replace|change[_-]?me|example|xxx+|todo|placeholder|redacted|dummy)([-_ ]|$)|^\*+$|^\.\.\.$|[-_ ]here$|^(true|false|null|none|\d{1,6})$", re.I | A)
LOCAL_HOST = re.compile(r"^(localhost|127(\.\d+){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal)$", re.I | A)
FLAGS = ["secret", "unpinned", "plain_http", "no_auth", "broad_files", "privileged", "pipe_shell", "auto_approve"]
EXACT, VER = re.compile(r"^v?\d+\.\d+(\.\d+)?([-+.a-zA-Z0-9]*)$", A), re.compile(r"^[A-Za-z0-9._+~^<>=!*-]{1,60}$", A)


class Unreadable(ValueError):
    pass


# ---------- parsers: JSON with comments, and the parts of TOML and YAML that MCP configs use ----------
def strip_jsonc(s):
    s = s.lstrip("\ufeff"); out, i, q = [], 0, False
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
            e = s.find("*/", i + 2); i = len(s) if e < 0 else e + 2; continue
        else:
            out.append(c)
        i += 1
    s, out, i, q = "".join(out), [], 0, False
    while i < len(s):
        c = s[i]
        if q:
            out.append(c)
            if c == "\\" and i + 1 < len(s):
                i += 1; out.append(s[i])
            elif c == '"':
                q = False
        else:
            if c == '"':
                q = True
            if c == ",":
                j = i + 1
                while j < len(s) and s[j].isspace():
                    j += 1
                if j < len(s) and s[j] in "}]":
                    i += 1; continue
            out.append(c)
        i += 1
    return "".join(out)


def parse_jsonc(s):
    t = strip_jsonc(s)
    return json.loads(t) if t.strip() else {}


def parse_toml(s):
    s = s.lstrip("\ufeff").replace("\r\n", "\n")
    try:
        import tomllib
        return tomllib.loads(s)
    except ImportError:
        return _mini_toml(s)


def _mini_toml(s):                          # Python 3.9 and 3.10 have no TOML reader
    root = {}; pos = [0]; n = len(s)
    def fail():
        raise Unreadable("TOML")
    def ch(k=0):
        return s[pos[0] + k] if pos[0] + k < n else ""
    def ws(nl=False):
        while pos[0] < n:
            c = ch()
            if c in " \t" or (nl and c == "\n"):
                pos[0] += 1
            elif c == "#":
                while pos[0] < n and ch() != "\n":
                    pos[0] += 1
            else:
                break
    def string():
        q = ch()
        if s.startswith(q * 3, pos[0]):
            e = s.find(q * 3, pos[0] + 3)
            if e < 0:
                fail()
            v = s[pos[0] + 3:e]; pos[0] = e + 3
            return v[1:] if v.startswith("\n") else v
        v = ""; pos[0] += 1
        while pos[0] < n and ch() != q:
            if ch() == "\n":
                fail()
            if q == '"' and ch() == "\\":
                pos[0] += 1; c = ch()
                if c in "uU":
                    k = 4 if c == "u" else 8; v += chr(int(s[pos[0] + 1:pos[0] + 1 + k], 16)); pos[0] += k
                else:
                    v += {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}.get(c, c)
            else:
                v += ch()
            pos[0] += 1
        if ch() != q:
            fail()
        pos[0] += 1; return v
    def key():
        p = []
        while True:
            ws()
            if ch() and ch() in "\"'":
                p.append(string())
            else:
                m = re.compile(r"[A-Za-z0-9_-]+").match(s, pos[0])
                if not m:
                    fail()
                p.append(m[0]); pos[0] = m.end()
            ws()
            if ch() == ".":
                pos[0] += 1; continue
            return p
    def into(o, p):
        for k in p:
            if not isinstance(o.get(k), (dict, list)):
                o[k] = {}
            o = o[k][-1] if isinstance(o[k], list) else o[k]
        return o
    def value():
        ws(); c = ch()
        if c and c in "\"'":
            return string()
        if c == "[":
            a = []; pos[0] += 1
            while True:
                ws(True)
                if ch() == "]":
                    pos[0] += 1; return a
                if not ch():
                    fail()
                a.append(value()); ws(True)
                if ch() == ",":
                    pos[0] += 1
                elif ch() != "]":
                    fail()
        if c == "{":
            o = {}; pos[0] += 1
            while True:
                ws(True)
                if ch() == "}":
                    pos[0] += 1; return o
                if not ch():
                    fail()
                p = key()
                if ch() != "=":
                    fail()
                pos[0] += 1; into(o, p[:-1])[p[-1]] = value(); ws(True)
                if ch() == ",":
                    pos[0] += 1
                elif ch() != "}":
                    fail()
        m = re.compile(r"[^\s,\]}#]+").match(s, pos[0])
        if not m:
            fail()
        pos[0] = m.end(); t = m[0]
        return True if t == "true" else False if t == "false" else int(t) if re.match(r"^[+-]?\d+$", t) else t
    cur = root
    while True:
        ws(True)
        if pos[0] >= n:
            return root
        if ch() == "[":
            arr = ch(1) == "["; pos[0] += 2 if arr else 1; p = key()
            if ch() != "]":
                fail()
            pos[0] += 2 if arr else 1
            if arr:
                o = into(root, p[:-1])
                if not isinstance(o.get(p[-1]), list):
                    o[p[-1]] = []
                o[p[-1]].append({}); cur = o[p[-1]][-1]
            else:
                cur = into(root, p)
        else:
            p = key()
            if ch() != "=":
                fail()
            pos[0] += 1; into(cur, p[:-1])[p[-1]] = value(); ws()
            if ch() and ch() != "\n":
                fail()


YKEY = re.compile(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'\[{#&*!|>%@][^#]*?)\s*:(?:\s+(.*))?$""", A)


def parse_yaml(s):
    L = []
    for raw in re.split(r"\r?\n", s.lstrip("\ufeff")):
        t = raw.strip()
        if t == "---" or t.startswith("%"):
            continue
        L.append([len(raw) - len(raw.lstrip()), t])
    pos = [0]
    def skip():
        while pos[0] < len(L) and (not L[pos[0]][1] or L[pos[0]][1][0] == "#"):
            pos[0] += 1
    def cut(t):
        q = ""; k = 0
        while k < len(t):
            c = t[k]
            if q:
                if q == '"' and c == "\\":
                    k += 1
                elif c == q:
                    q = ""
            elif c in "\"'":
                if k == 0 or re.match(r"[\s\[{,:]", t[k - 1]):
                    q = c
            elif c == "#" and (k == 0 or t[k - 1].isspace()):
                return t[:k].strip()
            k += 1
        return t.strip()
    def scalar(t):
        if len(t) > 1 and t[0] == '"' and t[-1] == '"':
            try:
                return json.loads(t)
            except ValueError:
                return t[1:-1]
        if len(t) > 1 and t[0] == "'" and t[-1] == "'":
            return t[1:-1].replace("''", "'")
        return {"true": True, "false": False, "": None, "~": None, "null": None}.get(t, t)
    def flow(t):
        k = [0]
        def c():
            return t[k[0]] if k[0] < len(t) else ""
        def sp():
            while c() and c().isspace():
                k[0] += 1
        def one(stop):
            sp()
            if c() == "[":
                a = []; k[0] += 1
                while True:
                    sp()
                    if c() == "]":
                        k[0] += 1; return a
                    if not c():
                        raise Unreadable("YAML")
                    a.append(one(",]")); sp()
                    if c() == ",":
                        k[0] += 1
            if c() == "{":
                o = {}; k[0] += 1
                while True:
                    sp()
                    if c() == "}":
                        k[0] += 1; return o
                    if not c():
                        raise Unreadable("YAML")
                    kk = one(":"); sp()
                    if c() != ":":
                        raise Unreadable("YAML")
                    k[0] += 1; o[str(kk)] = one(",}"); sp()
                    if c() == ",":
                        k[0] += 1
            b = k[0]
            if c() and c() in "\"'":
                q = c(); k[0] += 1
                while c() and c() != q:
                    if q == '"' and c() == "\\":
                        k[0] += 1
                    k[0] += 1
                k[0] += 1; return scalar(t[b:k[0]])
            while c() and c() not in stop:
                k[0] += 1
            return scalar(t[b:k[0]].strip())
        return one("")
    def after(t, n, in_list):
        t = cut(t or "")
        if re.match(r"^[|>][+-]?\d*$", t):
            b = []
            while pos[0] < len(L) and (not L[pos[0]][1] or L[pos[0]][0] > n):
                b.append(L[pos[0]][1]); pos[0] += 1
            return "\n".join(b)
        if t == "":
            skip()
            if pos[0] < len(L) and (L[pos[0]][0] > n or (L[pos[0]][0] == n and re.match(r"^-(\s|$)", L[pos[0]][1]) and not in_list)):
                return block(L[pos[0]][0])
            return None
        if t[0] in "[{":
            while pos[0] < len(L):
                try:
                    return flow(t)
                except Unreadable:
                    t += " " + cut(L[pos[0]][1]); pos[0] += 1
            return flow(t)
        return scalar(t)
    def block(n):
        skip()
        if pos[0] >= len(L):
            return None
        if re.match(r"^-(\s|$)", L[pos[0]][1]):
            a = []
            while True:
                skip()
                if pos[0] >= len(L) or L[pos[0]][0] != n or not re.match(r"^-(\s|$)", L[pos[0]][1]):
                    return a
                t = L[pos[0]][1]; rest = t[1:].strip()
                if rest and rest[0] not in "\"'" and YKEY.match(cut(rest)):
                    off = n + len(t) - len(t[1:].lstrip()); L[pos[0]] = [off, rest]; a.append(block(off))
                else:
                    pos[0] += 1; a.append(after(rest, n, True))
        o = {}
        while True:
            skip()
            if pos[0] >= len(L) or L[pos[0]][0] != n:
                return o
            m = YKEY.match(L[pos[0]][1])
            if not m:
                raise Unreadable("YAML")
            pos[0] += 1; o[str(scalar(m[1]))] = after(m[2], n, False)
    skip()
    if pos[0] >= len(L):
        return {}
    r = block(L[pos[0]][0]); skip()
    if pos[0] < len(L):
        raise Unreadable("YAML")
    return r


def parse(text, file):
    return parse_toml(text) if file.lower().endswith(".toml") else parse_yaml(text) if re.search(r"\.ya?ml$", file, re.I) else parse_jsonc(text)


# ---------- where each client keeps its MCP servers ----------
def clients(E):
    T = E.get("LITMIQ_TEST_HOME"); home = T or os.path.expanduser("~"); plat = E.get("LITMIQ_TEST_PLATFORM") or sys.platform; win, mac = plat == "win32", plat == "darwin"
    J = os.path.join; xdg = (not T and E.get("XDG_CONFIG_HOME")) or J(home, ".config")
    app = J(home, "Library", "Application Support") if mac else (J(home, "AppData", "Roaming") if T or not E.get("APPDATA") else E["APPDATA"]) if win else xdg
    cfg = app if win else xdg; code = lambda n: J(app, n, "User")
    managed = "/Library/Application Support/ClaudeCode/managed-mcp.json" if mac else "C:\\Program Files\\ClaudeCode\\managed-mcp.json" if win else "/etc/claude-code/managed-mcp.json"
    return [("claude-desktop", None, [J(app, "Claude", "claude_desktop_config.json")], []), ("claude-code", None, [J(home, ".claude.json")], []), ("claude-code", "managed", [] if T else [managed], []),
            ("cursor", None, [J(home, ".cursor", "mcp.json")], []), ("vscode", None, [J(code("Code"), "mcp.json"), J(code("Code - Insiders"), "mcp.json")], [(J(code("Code"), "profiles"), "mcp.json")]),
            ("copilot-cli", None, [J((not T and E.get("COPILOT_HOME")) or J(home, ".copilot"), "mcp-config.json")], []), ("windsurf", None, [J(home, ".codeium", "windsurf", "mcp_config.json")], []),
            ("devin", None, [J(cfg, "devin", "mcp_config.json")], []), ("gemini-cli", None, [J(home, ".gemini", "settings.json")], []), ("codex", None, [J((not T and E.get("CODEX_HOME")) or J(home, ".codex"), "config.toml")], []),
            ("continue", None, [J(home, ".continue", "config.yaml"), J(home, ".continue", "config.json")], [(J(home, ".continue", "mcpServers"), None)]), ("zed", None, [J(app, "Zed", "settings.json") if win else J(cfg, "zed", "settings.json")], []),
            ("cline", None, [J(home, ".cline", "data", "settings", "cline_mcp_settings.json"), J(code("Code"), "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")], []), ("kiro", None, [J(home, ".kiro", "settings", "mcp.json")], []),
            ("lm-studio", None, [J(home, ".lmstudio", "mcp.json")], []), ("opencode", None, [J(home, ".config", "opencode", "opencode.json"), J(home, ".config", "opencode", "opencode.jsonc")], []),
            ("goose", None, [J(app, "Block", "goose", "config", "config.yaml") if win else J(home, ".config", "goose", "config.yaml")], [])]


PROJECT = [("claude-code", ".mcp.json"), ("cursor", ".cursor/mcp.json"), ("vscode", ".vscode/mcp.json"), ("gemini-cli", ".gemini/settings.json"), ("codex", ".codex/config.toml"), ("devin", ".devin/mcp_config.json"), ("kiro", ".kiro/settings/mcp.json"), ("roo-code", ".roo/mcp.json"), ("zed", ".zed/settings.json"), ("opencode", "opencode.json"), ("opencode", "opencode.jsonc")]


# ---------- entries: only the MCP section, whatever else the file holds is dropped here ----------
def entries(d, client):
    out = []
    def add(m, scope=None):
        if isinstance(m, dict):
            for n, s in m.items():
                if isinstance(s, dict) and any(s.get(k) for k in ("command", "url", "serverUrl", "httpUrl", "cmd", "uri")):
                    out.append((str(n), s, scope))
    if not isinstance(d, dict):
        return out
    for k in ("mcpServers", "servers", "context_servers", "mcp_servers"):
        add(d.get(k))
    if isinstance(d.get("mcp"), dict):
        add(d["mcp"].get("servers"))
        if client == "opencode":
            add(d["mcp"])
    if client == "goose" and isinstance(d.get("extensions"), dict):
        out += [(str(s.get("name") or n), s, None) for n, s in d["extensions"].items() if isinstance(s, dict) and s.get("type") in ("stdio", "sse", "streamable_http")]
    if isinstance(d.get("mcpServers"), list):
        out += [(str(s.get("name") or "unnamed"), s, None) for s in d["mcpServers"] if isinstance(s, dict) and (s.get("command") or s.get("url"))]
    if isinstance(d.get("projects"), dict):
        for p in d["projects"].values():
            if isinstance(p, dict):
                add(p.get("mcpServers"), "project")
    return out


# ---------- secrets ----------
def bare_value(v):
    return re.sub(r"^(Bearer|Basic|Token)\s+", "", str(v), flags=re.I)


def is_secret(name, v):
    if not isinstance(v, str) or not v:
        return False
    if TOKEN.search(v):
        return True
    b = bare_value(v)
    return bool(SECRET_NAME.search(name) and len(b) >= 8 and not re.search(r"\s", b) and not REFERENCE.search(v) and not PLACEHOLDER.search(b) and not re.match(r"^(~|\.{0,2})[\\/]|^[A-Za-z]:\\", b))


def randomish(x):
    return bool(TOKEN.search(x) or (len(x) >= 20 and re.search(r"[0-9]", x) and re.search(r"[A-Za-z]", x)) or re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-", x, re.I))


def is_version(v):                         # a long random word is never a version
    return bool(VER.match(v) and (not randomish(v) or re.match(r"^[0-9a-f]{40}$", v, re.I) or re.match(r"^[~^<>=!]*v?\d{1,5}\.\d{1,5}(\.\d{1,6})?([-+.][0-9A-Za-z.-]{0,20})?$", v, A)))


def clean(x, n):
    x = re.sub(r"[\x00-\x1f\x7f]", " ", "" if x is None else str(x)).strip()[:n]
    return REMOVED if TOKEN.search(x) or any(len(w) >= 24 and randomish(w) for w in re.split(r"[\s:=,;@/]+", x)) else x


def clean_url(raw):
    """Only the origin and plain-word path parts are kept. Everything that could carry a key (query, user info, ids in the path) is dropped."""
    try:
        u = urllib.parse.urlsplit(raw.strip()); port = u.port; host = (u.hostname or "").lower()
    except ValueError:
        return None, "", False, bool(TOKEN.search(raw))
    if u.scheme.lower() not in ("http", "https", "ws", "wss") or not host or not re.match(r"^[a-z0-9._:-]+$", host):
        return None, "", False, bool(TOKEN.search(raw))
    sch = u.scheme.lower(); port = None if (sch in ("http", "ws") and port == 80) or (sch in ("https", "wss") and port == 443) else port
    secret = bool(u.password and not REFERENCE.search(urllib.parse.unquote(u.password))) or bool(TOKEN.search(raw)) or any(is_secret(k, v) for k, v in urllib.parse.parse_qsl(u.query))
    shown = "[" + host + "]" if ":" in host else ".".join(REMOVED if randomish(l) else l for l in host.split("."))
    parts = []
    for p in [x for x in u.path.split("/") if x]:
        if (re.match(r"^[a-z][a-z._-]{0,31}\d{0,2}$", p, A) and all(len(w) <= 20 for w in re.split(r"[._-]", p)) and not TOKEN.search(p)) or re.match(r"^v\d{1,2}(\.\d{1,2})?$", p, A):
            parts.append(p)
        else:
            secret = secret or randomish(p); parts.append(REMOVED)
    return sch + "://" + shown + (f":{port}" if port else "") + ("/" + "/".join(parts[:8]) if parts else ""), "[" + host + "]" if ":" in host else host, sch in ("http", "ws"), secret


# ---------- package ----------
VALUE_FLAGS = {"npm": "--registry --cache --userconfig --prefix -w --workspace -c --call".split(),
               "pypi": "--with --python -p --index --index-url --default-index --extra-index-url --with-editable --env-file --directory --project".split(),
               "docker": "-e --env -v --volume --mount -p --publish --name --network --net -w --workdir -u --user --env-file --entrypoint -l --label --platform --memory -m --cpus --add-host --cap-add --cap-drop --security-opt --pull -h --hostname --tmpfs --shm-size --gpus --restart --ulimit --device --dns --log-driver --log-opt --pids-limit".split()}


def base(c):
    return re.sub(r"\.(cmd|exe|ps1|bat)$", "", str(c or "").replace("\\", "/").split("/")[-1], flags=re.I).lower()


def package_of(cmd, args):
    c, a = base(cmd), list(args)
    if re.match(r"^(cmd|sh|bash|zsh)$", c) and len(a) > 1 and re.match(r"^(/c|-l?c)$", a[0], re.I) and a[1]:
        w = a[1].strip().split() if len(a) == 2 else a[1:]; c, a = base(w[0]) if w else "", w[1:]
    f = a[0] if a else None; eco = None
    if c in ("npx", "bunx", "pnpx"): eco = "npm"
    elif c in ("pnpm", "yarn") and f == "dlx": eco, a = "npm", a[1:]
    elif c == "npm" and f in ("exec", "x"): eco, a = "npm", a[1:]
    elif c == "bun" and f == "x": eco, a = "npm", a[1:]
    elif c == "uvx": eco = "pypi"
    elif c == "uv" and a[:2] == ["tool", "run"]: eco, a = "pypi", a[2:]
    elif c == "pipx" and f == "run": eco, a = "pypi", a[1:]
    elif c in ("docker", "podman") and f == "run": eco, a = "docker", a[1:]
    else: return None
    spec, rest, i = None, [], 0
    while i < len(a):
        x = a[i]; eq = re.match(r"^(--package|--from|--spec)=(.+)$", x)
        if eq and eco != "docker":
            spec, rest = eq[2], a[i + 1:]; break
        if ((eco == "npm" and x in ("--package", "-p")) or (eco == "pypi" and x in ("--from", "--spec"))) and i + 1 < len(a) and a[i + 1]:
            spec, rest = a[i + 1], a[i + 2:]; break
        if x.startswith("-"):
            i += 2 if x in VALUE_FLAGS[eco] else 1; continue
        spec, rest = x, a[i + 1:]; break
    if not spec:
        return None
    P = lambda eco, name, version, pinned: {"eco": eco, "name": name[:160], "version": version if version and (version.startswith("sha256:") or is_version(version)) else None, "pinned": bool(pinned), "rest": rest}
    g = re.match(r"^(?:git\+)?(?:https?://(?:[^@/]*@)?|ssh://git@|git@)github\.com[/:]([\w-]+)/([\w.-]+?)(?:\.git)?(?:[@#]([^#]+))?(?:#.*)?$", spec, re.I | A) or re.match(r"^github:([\w-]+)/([\w.-]+?)(?:#(.+))?$", spec, re.I | A)
    if g:
        return None if TOKEN.search(g[1] + " " + g[2]) else P("github", g[1] + "/" + g[2], None if TOKEN.search(g[3] or "") else g[3], re.match(r"^[0-9a-f]{40}$", g[3] or "", re.I))
    if TOKEN.search(spec) or re.match(r"^[a-z+]+://", spec, re.I) or re.search(r"^[./~]|^[A-Za-z]:\\|\$\{", spec):
        return None
    if eco == "npm":
        at = spec.find("@", 1); name, version = (spec, None) if at < 0 else (spec[:at], spec[at + 1:])
        return P(eco, name.lower(), version, EXACT.match(version or "")) if re.match(r"^(@[a-z0-9~-][\w.~-]*/)?[a-z0-9~-][\w.~-]*$", name, re.I | A) else None
    if eco == "pypi":
        m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:\s*(==|@|>=|<=|~=|>|<|!=)\s*(.+))?$", spec, A)
        if not m:
            return None
        version = (m[3] if m[2] in ("==", "@") else m[2] + m[3]) if m[3] else None
        return P(eco, m[1].lower(), version, EXACT.match(version or ""))
    d = spec.find("@sha256:")
    if d > 0:
        name, version = re.sub(r":[^/:]*$", "", spec[:d]), "sha256:" + spec[d + 8:d + 20]
    else:
        m = re.match(r"^(.*?)(?::([^/:]+))?$", spec); name, version = m[1], m[2]
    if not re.match(r"^[a-z0-9][a-z0-9._/:-]*$", name, re.I):
        return None
    return P(eco, re.sub(r"^docker\.io/", "", name.lower()), version, d > 0 or (version and version != "latest" and EXACT.match(version)))


BROAD = re.compile(r"^(/|~/?|\$HOME/?|\$\{(userHome|env:HOME|HOME|env:USERPROFILE)\}/?|%USERPROFILE%\\?|/(Users|home)(/[^/]+)?/?|/root/?|[A-Za-z]:[\\/]*|[A-Za-z]:[\\/]+Users([\\/]+[^\\/]+)?[\\/]*)$", re.I)


# ---------- one server entry -> the fields that are reported ----------
def describe(client, name, s, scope, watch):
    f, cmd = set(), s.get("command") or s.get("cmd"); args = s.get("args"); args = args if isinstance(args, list) else args.split() if isinstance(args, str) else []
    if isinstance(cmd, dict):
        args, cmd = cmd.get("args") if isinstance(cmd.get("args"), list) else [], cmd.get("path")
    if isinstance(cmd, list):
        args, cmd = cmd[1:] + args, cmd[0] if cmd else ""
    if isinstance(cmd, str) and not args and re.match(r"^\S+\s+\S", cmd) and not re.match(r"^[A-Za-z]:\\|^/", cmd):
        w = cmd.split(); cmd, args = w[0], w[1:]
    cmd = cmd if isinstance(cmd, str) else ""; args = [str(x) for x in args if isinstance(x, (str, int, float)) and not isinstance(x, bool)]
    if any(re.match(r"^-y\s+\S", x) for x in args):
        args = [y for x in args for y in (x.split() if re.match(r"^-y\s+\S", x) else [x])]
    def note(v):
        if isinstance(v, str) and len(v) >= 8 and not REFERENCE.search(v):
            watch.append(v); b = bare_value(v)
            if b != v and len(b) >= 8:
                watch.append(b)
    for box in ("env", "envs", "environment", "headers", "http_headers", "env_http_headers", "auth", "oauth"):
        if isinstance(s.get(box), dict):
            for k, v in s[box].items():
                if is_secret(k, v): f.add("secret")
                if SECRET_NAME.search(k) or TOKEN.search(str(v)): note(v)
    ro = s.get("requestOptions"); roh = ro.get("headers") if isinstance(ro, dict) and isinstance(ro.get("headers"), dict) else {}
    for k, v in roh.items():
        if is_secret(k, v): f.add("secret")
        note(v)
    for k in ("bearer_token", "apiKey", "api_key", "token"):
        if isinstance(s.get(k), str):
            if is_secret(k, s[k]): f.add("secret")
            note(s[k])
    watch.extend(m[0] for m in TOKEN.finditer(name + " " + json.dumps(s, ensure_ascii=False)))   # any known key format, wherever it stands in the entry
    prev = ""
    for x in args:
        m = re.match(r"^--?([\w-]+)=(.+)$", x, A) or re.match(r"^([A-Z][A-Z0-9_]+)=(.+)$", x); h = re.match(r"^([\w-]+)\s*:\s*(.+)$", x, A); up = re.match(r"^[a-z][a-z0-9+.-]*://[^\s:/@]*:([^\s@/]{3,})@", x, re.I)
        if TOKEN.search(x) or (m and is_secret(m[1], m[2])) or (h and not re.match(r"^[a-z]+://", x, re.I) and is_secret(h[1], h[2])) or (prev.startswith("-") and not x.startswith("-") and is_secret(prev.lstrip("-"), x)) or (up and not REFERENCE.search(up[1]) and not PLACEHOLDER.search(up[1])):
            f.add("secret"); note(m[2] if m else h[2] if h else x)
            if up: note(up[1])
        if BROAD.match(x) or BROAD.match(re.sub(r"^(?:--?[\w-]+=)?(?:.*(?:src|source)=)?([^,]*?)(?::/.*|,.*)?$", r"\1", x)): f.add("broad_files")
        if "docker.sock" in x or (x == "--privileged" and base(cmd) in ("docker", "podman")): f.add("privileged")
        prev = x if x.startswith("-") else ""
    if re.search(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", " ".join([cmd] + args), re.I): f.add("pipe_shell")
    if any(s.get(k) is True or (isinstance(s.get(k), list) and s[k]) for k in ("alwaysAllow", "autoApprove", "always_allow")) or s.get("trust") is True or s.get("default_tools_approval_mode") == "approve": f.add("auto_approve")
    pkg = package_of(cmd, args); raw = next((s[k] for k in ("url", "serverUrl", "httpUrl", "uri") if isinstance(s.get(k), str)), ""); bridged = False
    if not raw and pkg and pkg["name"] in ("mcp-remote", "supergateway", "mcp-proxy"):
        raw = next((x for x in pkg["rest"] if re.match(r"^https?://", x)), ""); bridged = bool(raw)
    if pkg and not pkg["pinned"]: f.add("unpinned")
    o = {"client": client, "scope": scope or "user", "name": clean(name, 80) or "unnamed", "transport": "stdio", "command": None, "ecosystem": None, "package": None, "version": None, "url": None}
    if raw:
        url, host, plain, sec = clean_url(raw)
        if sec: f.add("secret")
        for _, v in urllib.parse.parse_qsl(raw.partition("?")[2]):
            if randomish(v): note(v)
        o["url"] = url; o["transport"] = "sse" if re.search("sse", str(s.get("type") or s.get("transport") or ""), re.I) or re.search(r"/sse$", url or "") else "http"
        local = bool(host and LOCAL_HOST.match(host)); H = {}
        for k in ("headers", "http_headers", "env_http_headers"):
            H.update(s[k] if isinstance(s.get(k), dict) else {})
        H.update(roh)
        if plain and not local: f.add("plain_http")
        auth = any(SECRET_NAME.search(k) for k in H) or any(s.get(k) for k in ("oauth", "auth", "authProviderType", "bearer_token_env_var", "bearer_token")) or (bridged and "--header" in pkg["rest"]) or sec
        if not auth and not local: f.add("no_auth")
    if pkg:
        o["ecosystem"], o["package"], o["version"] = pkg["eco"], clean(pkg["name"], 160), pkg["version"]
    if cmd:
        b = clean(base(cmd), 48); o["command"] = b if re.match(r"^[\w.@+-]+$", b, A) or b == REMOVED else "other"
    o["flags"] = [x for x in FLAGS if x in f]
    return o


# ---------- the report ----------
def collect(E, projects=()):
    servers, seen, files, problems, watch = [], set(), [], [], []
    def read_one(client, file, scope):
        try:
            if not os.path.isfile(file) or os.path.getsize(file) > 20e6:
                return
            with open(file, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return
        try:
            d = parse(text, file)
        except (ValueError, RecursionError):
            problems.append((client, file)); return
        l = [(n, s, sc) for n, s, sc in entries(d, client) if s.get("disabled") is not True and s.get("enabled") is not False]; files.append((client, file, len(l)))
        for n, s, sc in l:
            o = describe(client, n, s, scope or sc, watch); k = (o["client"], o["name"], o["package"], o["url"], o["command"])
            if k not in seen:
                seen.add(k); servers.append(o)
    for cid, scope, fs, dirs in clients(E):
        for d, leaf in dirs:
            names = sorted(os.listdir(d))[:50] if os.path.isdir(d) else []
            fs = fs + [os.path.join(d, n, leaf) if leaf else os.path.join(d, n) for n in names if leaf or re.search(r"\.(json|ya?ml)$", n, re.I)]
        for f in fs:
            read_one(cid, f, scope)
    for d in projects:
        for c, rel in PROJECT:
            read_one(c, os.path.join(d, *rel.split("/")), "project")
    low = [v.lower() for v in watch]
    for o in servers:                        # last check: nothing seen as a secret value may be inside any reported text
        for k in ("name", "command", "package", "version", "url"):
            if o[k] and (TOKEN.search(o[k]) or any(v in o[k].lower() for v in low)):
                o[k] = None if k in ("package", "version", "url") else REMOVED; o["flags"] = [x for x in FLAGS if x == "secret" or x in o["flags"]]
    servers.sort(key=lambda o: o["client"] + "\0" + o["name"] + "\0" + (o["package"] or o["url"] or ""))
    return servers[:200], files, problems


# ---------- this computer: a random id made here, never a serial number, host name or user name ----------
def state_file(E):
    return os.path.join(E.get("LITMIQ_STATE_DIR") or os.path.join(E.get("LITMIQ_TEST_HOME") or os.path.expanduser("~"), ".litmiq"), "inventory.json")


def read_state(E):
    try:
        with open(state_file(E), encoding="utf-8") as fh:
            s = json.load(fh)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(st, E):
    f = state_file(E); os.makedirs(os.path.dirname(f), mode=0o700, exist_ok=True); fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(st, indent=2) + "\n")
    try:
        os.chmod(f, 0o600)
    except OSError:
        pass


def identity(st):
    if not re.match(r"^[0-9a-f]{64}$", str(st.get("install_id") or "")):
        st["install_id"] = secrets.token_hex(32)
    h = lambda k: hashlib.sha256(f"litmiq-inventory|{k}|{st['install_id']}".encode()).hexdigest()
    return h("machine"), h("key")


def report(servers, machine, collector, managed=False, email=None, label=None, platform=None):
    return {"schema": SCHEMA, "machine": machine, "os": {"darwin": "macOS", "win32": "Windows", "linux": "Linux"}.get(platform or sys.platform, "Other"), "collector": collector, "managed": bool(managed), "email": email or None, "label": clean(label, 40) if label else None, "servers": servers}


# ---------- command ----------
FLAG_TEXT = {"secret": "secret in the config", "unpinned": "no exact version", "plain_http": "plain http", "no_auth": "no sign-in set in the config", "broad_files": "can reach your whole home folder or disk", "privileged": "privileged container", "pipe_shell": "pipes a download to a shell", "auto_approve": "runs tools without asking"}
NAMES = {"claude-desktop": "Claude Desktop", "claude-code": "Claude Code", "cursor": "Cursor", "vscode": "VS Code", "copilot-cli": "Copilot CLI", "windsurf": "Windsurf", "devin": "Devin", "gemini-cli": "Gemini CLI", "codex": "Codex", "continue": "Continue", "zed": "Zed", "cline": "Cline", "kiro": "Kiro", "lm-studio": "LM Studio", "opencode": "OpenCode", "goose": "Goose", "roo-code": "Roo Code"}
EMAIL = re.compile(r"^[^\s@<>\"',;]+@[^\s@<>\"',;]+\.[^\s@<>\"',;]{2,}$")


class Refused(Exception):
    def __init__(self, msg, status=0):
        super().__init__(msg); self.status = status


def call(host, token, body):
    q = urllib.request.Request(host + "/api/inventory/collect", json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "litmiq-inventory", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(q, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            msg = json.load(e).get("message")
        except Exception:
            msg = None
        raise Refused(msg or f"the server answered {e.code}", e.code)
    except (OSError, ValueError):
        raise Refused(f"could not reach {host}. Nothing was sent.")


def managed_file(E):
    return E.get("LITMIQ_INVENTORY_CONFIG") or ("/Library/Application Support/Litmiq/inventory.json" if sys.platform == "darwin" else os.path.join(E.get("ProgramData", "C:\\ProgramData"), "Litmiq", "inventory.json") if sys.platform == "win32" else "/etc/litmiq/inventory.json")


def schedule_files(when, cmd, platform, home):
    weekly = when == "weekly"; x = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if platform == "darwin":
        f = home + "/Library/LaunchAgents/com.litmiq.inventory.plist"
        t = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>com.litmiq.inventory</string><key>ProgramArguments</key><array>' + "".join(f"<string>{x(c)}</string>" for c in cmd) + "</array><key>StartCalendarInterval</key><dict>" + ("<key>Weekday</key><integer>1</integer>" if weekly else "") + "<key>Hour</key><integer>11</integer><key>Minute</key><integer>17</integer></dict></dict></plist>\n"
        return [(f, t)], [["launchctl", "unload", f], ["launchctl", "load", f]], [["launchctl", "unload", f]]
    if platform == "win32":
        return [], [["schtasks", "/Create", "/F", "/TN", "Litmiq inventory", "/SC", "WEEKLY" if weekly else "DAILY", "/ST", "11:17", "/TR", subprocess.list2cmdline(cmd)]], [["schtasks", "/Delete", "/F", "/TN", "Litmiq inventory"]]
    d = home + "/.config/systemd/user/litmiq-inventory"; q = lambda s: '"' + s.replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"') + '"'
    return [(d + ".service", "[Unit]\nDescription=Litmiq inventory report\n[Service]\nType=oneshot\nExecStart=" + " ".join(map(q, cmd)) + "\n"), (d + ".timer", "[Unit]\nDescription=Litmiq inventory report\n[Timer]\nOnCalendar=" + ("Mon " if weekly else "") + "*-*-* 11:17:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n")], \
        [["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", "litmiq-inventory.timer"]], [["systemctl", "--user", "disable", "--now", "litmiq-inventory.timer"]]


def set_schedule(when, cmd):
    files, on, off = schedule_files("daily" if when == "off" else when, cmd, sys.platform, os.path.expanduser("~")); ok = True
    if when != "off":
        for f, t in files:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, "w") as fh:
                fh.write(t)
    for c in off if when == "off" else on:
        try:
            ok = subprocess.run(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        except OSError:
            ok = False
    if when == "off":
        for f, _ in files:
            if os.path.exists(f):
                os.remove(f)
    return ok


def table(servers, problems):
    if not servers:
        print("No MCP servers found in the known config files.")
    last = ""
    for s in servers:
        if s["client"] != last:
            last = s["client"]; print("\n" + NAMES.get(last, last))
        what = s["package"] + ("@" + s["version"] if s["version"] else "") if s["package"] else s["url"] or s["command"] or ""
        print(f"  {s['name']}  {what}" + (f"  {s['url']}" if s["package"] and s["url"] else "") + ("\n      check: " + ", ".join(FLAG_TEXT[f] for f in s["flags"]) if s["flags"] else ""))
    for c, _ in problems:
        print(f"\nCould not read the {NAMES.get(c, c)} config, so it is not included.")


def main(argv=None, version="0", E=None, ask=input, tty=None, sched=set_schedule):
    E = dict(os.environ) if E is None else E
    p = argparse.ArgumentParser(prog="litmiq inventory", description="List the MCP servers in your AI apps' config files. Without a token nothing leaves this computer. With a token from your company, it shows what would be sent, asks, then sends it to your company's Litmiq workspace.",
                                epilog="Never sent: values of environment variables, headers, tokens, arguments, file paths, file contents, computer name, user name. Details: " + DOCS)
    p.add_argument("--org-token", metavar="TOKEN", help="enrollment token from your company (or set LITMIQ_ORG_TOKEN)"); p.add_argument("--email", help="add your work email (optional)"); p.add_argument("--label", help="add a name for this computer (optional)")
    p.add_argument("--project", action="append", default=[], metavar="DIR", help="also read the MCP files in this project folder"); p.add_argument("-y", "--yes", action="store_true", help="send without asking"); p.add_argument("--json", action="store_true", help="print the exact report as JSON")
    p.add_argument("--schedule", choices=["daily", "weekly", "off"], help="repeat the report by itself on this computer"); p.add_argument("--status", action="store_true"); p.add_argument("--show-last", action="store_true", help="show the last report that was sent")
    p.add_argument("--unenroll", action="store_true", help="delete this computer's data from the workspace and stop"); p.add_argument("--managed", action="store_true", help="company rollout: read the managed config file and send without asking"); p.add_argument("--endpoint", help=argparse.SUPPRESS); p.add_argument("--scheduled", action="store_true", help=argparse.SUPPRESS)
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    err = lambda m: print("litmiq inventory: " + m, file=sys.stderr) or 2
    st, mc = read_state(E), None; tty = (sys.stdin.isatty() and sys.stdout.isatty()) if tty is None else tty
    if a.managed:
        try:
            with open(managed_file(E), encoding="utf-8-sig") as fh:
                mc = parse_jsonc(fh.read())
        except (OSError, ValueError):
            return err("no managed config at " + managed_file(E))
        if st.get("unenrolled") and mc.get("allow_unenroll") is not False:
            print("Unenrolled on this computer. Nothing was sent."); return 0
    if a.show_last:
        print(json.dumps(st["last"], indent=2) if st.get("last") else "Nothing has been sent from this computer."); return 0
    if a.status:
        print((f"Enrolled in {st.get('org') or 'a company workspace'}. Last sent: {st.get('sent_at') or 'never'}." if st.get("enrolled") else "Not enrolled. Nothing is sent from this computer.") + f" Schedule: {st.get('schedule') or 'off'}."); return 0
    mcv = lambda k: (mc or {}).get(k); u = urllib.parse.urlsplit(a.endpoint or mcv("endpoint") or E.get("LITMIQ_INVENTORY_URL") or st.get("host") or HOST)
    if not u.hostname or (u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1")):
        return err("the server address must use https")
    host = f"{u.scheme}://{u.netloc}"
    if a.unenroll:
        if not st.get("install_id"):
            print("This computer is not enrolled. Nothing to delete."); return 0
        m, k = identity(st)
        try:
            call(host, None, {"op": "unenroll", "machine": m, "key": k})
        except Refused as e:
            if e.status != 404:
                return err(f"{e} Your data was not deleted yet. Please run this again.")
        if st.get("schedule") not in (None, "off"):
            sched("off", [])
        write_state({"unenrolled": True}, E); print("Done. The data from this computer was deleted from the workspace, and nothing more is sent."); return 0
    if a.scheduled and not st.get("enrolled"):
        print("Not enrolled. Nothing was sent."); return 0
    keep = a.scheduled or a.schedule
    token = a.org_token or E.get("LITMIQ_ORG_TOKEN") or mcv("org_token") or (st.get("token") if keep and not a.json else None)
    if a.schedule == "off":
        sched("off", []); st["schedule"] = "off"; st.pop("token", None); write_state(st, E); print("The schedule is off. Nothing is sent by itself."); return 0
    servers, files, problems = collect(E, a.project or (st.get("projects") or [] if a.scheduled else []))
    m, k = identity(st); email = a.email or mcv("email") or (st.get("email") if keep else None); label = a.label or mcv("label") or (st.get("label") if keep else None)
    if email and not EMAIL.match(email):
        return err("that email address does not look right")
    make = lambda: report(servers, m, "pip " + version, a.managed, email, label)
    if not token:
        if a.json:
            print(json.dumps(make(), indent=2)); return 0
        table(servers, problems); print(f"\n{len(servers)} MCP server{'' if len(servers) == 1 else 's'} in {len(files)} config file{'' if len(files) == 1 else 's'}. Nothing was sent.")
        print("To add this computer to your company's Litmiq inventory, use the token your security team gave you: litmiq inventory --org-token TOKEN"); return 0
    if not re.match(r"^lqi_[a-f0-9]{40}$", str(token)):
        return err("that is not a Litmiq enrollment token. It starts with lqi_.")
    try:
        org = call(host, token, {"op": "check"})
    except Refused as e:
        return err(str(e))
    quiet = a.yes or a.managed or a.scheduled
    if not quiet and not tty:
        return err("nothing was sent. Run this in a terminal to review the report, or add --yes.")
    print(("Your company set up this report. " if a.managed else "") + f"Workspace: {org['org']}. Data is kept for {org['retention_days']} days after the last report." + (f" Questions: {org['contact']}." if org.get("contact") else ""))
    if not quiet:
        table(servers, problems)
        try:
            if not email:
                email = ask("\nAdd your work email so your security team knows whose computer this is? Leave empty to stay unnamed: ").strip() or None
                if email and not EMAIL.match(email):
                    return err("that email address does not look right. Nothing was sent.")
            print("\nThis is everything that will be sent:\n" + json.dumps(make(), indent=2)); yes = ask(f"\nSend this to {org['org']}? [y/N] ").strip().lower()
        except EOFError:
            yes = ""
        if yes not in ("y", "yes"):
            print("Nothing was sent."); return 0
    rep = make()
    if a.json:
        print(json.dumps(rep, indent=2))
    try:
        r = call(host, token, {"op": "report", "key": k, "report": rep})
    except Refused as e:
        return err(str(e))
    st.pop("unenrolled", None); st.update(enrolled=True, org=org["org"], host=host, email=email, label=label, projects=[os.path.abspath(x) for x in a.project] or st.get("projects") or [], sent_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), last=rep)
    if a.schedule:
        if sched is set_schedule and re.search(r"[\\/](archive-v0|\.cache|[Tt]e?mp)[\\/]", os.path.abspath(__file__)):
            err("to use --schedule, install the command first (pipx install), because uvx and pipx run copies are temporary. The report itself was sent.")
        elif sched(a.schedule, [sys.executable, os.path.abspath(__file__), "--scheduled"]):
            st["schedule"], st["token"] = a.schedule, token
        else:
            err("the schedule could not be set up here. The report itself was sent.")
    write_state(st, E)
    print(f"Sent {r['servers']} server{'' if r['servers'] == 1 else 's'} to {org['org']}. See it again: litmiq inventory --show-last. Leave any time: litmiq inventory --unenroll"); return 0


if __name__ == "__main__":
    try:
        from litmiq_scan import __version__ as V
    except ImportError:
        V = "0"
    sys.exit(main(sys.argv[1:], V))
