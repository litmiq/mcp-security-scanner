"""python3 -m unittest tests.test_inventory   (node is used too when it is installed)

Feeds the collector config files full of fake secrets, one set per AI client and operating system, and checks that no secret, path or user name is in the report.
The fake values are assembled at run time, so secret scanners do not flag this file."""
import json, os, random, shutil, string, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import litmiq_inventory as I

NODE = shutil.which("node")
rng = random.Random(7)
AL = string.ascii_letters + string.digits
def r(n, a=AL): return "".join(rng.choice(a) for _ in range(n - 3)) + "9aZ"
hx = "0123456789abcdef"

class Vault:
    """Every secret handed out here must be missing from the report."""
    def __init__(self): self.all = []
    def new(self, kind="plain"):
        v = {"openai": lambda: "sk-" + "proj-" + r(40), "github": lambda: "gh" + "p_" + r(36), "pat": lambda: "github" + "_pat_" + r(60), "slack": lambda: "xo" + "xb-" + r(30), "aws": lambda: "AK" + "IA" + r(16, string.ascii_uppercase + string.digits).upper(),
             "google": lambda: "AI" + "za" + r(35), "notion": lambda: "nt" + "n_" + r(40), "gitlab": lambda: "gl" + "pat-" + r(20), "npm": lambda: "np" + "m_" + r(36), "stripe": lambda: "sk" + "_live_" + r(24), "jwt": lambda: "ey" + "J" + r(20) + "." + "ey" + "J" + r(30) + "." + r(30),
             "linear": lambda: "lin" + "_api_" + r(40), "hf": lambda: "h" + "f_" + r(34), "sendgrid": lambda: "S" + "G." + r(22) + "." + r(43), "lqi": lambda: "lq" + "i_" + r(40, hx).lower().replace("z", "a"), "uuid": lambda: "%s-%s-%s-%s-%s" % tuple("".join(rng.choice(hx) for _ in range(k)) for k in (8, 4, 4, 4, 12)),
             "word": lambda: "correcthorse" + r(6, string.ascii_lowercase).lower(), "plain": lambda: r(28), "path": lambda: "zq" + r(12, string.ascii_lowercase).lower()}[kind]()
        self.all.append(v); return v

def paths(home, plat):
    app = os.path.join(home, *({"darwin": ("Library", "Application Support"), "win32": ("AppData", "Roaming"), "linux": (".config",)}[plat])); J = os.path.join; win = plat == "win32"
    return dict(claude_desktop=J(app, "Claude", "claude_desktop_config.json"), claude_code=J(home, ".claude.json"), cursor=J(home, ".cursor", "mcp.json"), vscode=J(app, "Code", "User", "mcp.json"), vscode_profile=J(app, "Code", "User", "profiles", "ab12", "mcp.json"), copilot=J(home, ".copilot", "mcp-config.json"),
                windsurf=J(home, ".codeium", "windsurf", "mcp_config.json"), devin=J(app if win else J(home, ".config"), "devin", "mcp_config.json"), gemini=J(home, ".gemini", "settings.json"), codex=J(home, ".codex", "config.toml"), cont=J(home, ".continue", "config.yaml"), cont_dir=J(home, ".continue", "mcpServers", "db.yaml"),
                zed=J(app, "Zed", "settings.json") if win else J(home, ".config", "zed", "settings.json"), cline=J(home, ".cline", "data", "settings", "cline_mcp_settings.json"), kiro=J(home, ".kiro", "settings", "mcp.json"), lmstudio=J(home, ".lmstudio", "mcp.json"), opencode=J(home, ".config", "opencode", "opencode.jsonc"), goose=J(app, "Block", "goose", "config", "config.yaml") if win else J(home, ".config", "goose", "config.yaml"))

def build(home, plat, V):
    n = V.new; P = paths(home, plat); proj = V.new("path")
    std = lambda cmd, args, **k: {"command": cmd, "args": args, **k}
    F = {}
    F["claude_desktop"] = {"globalShortcut": n("path"), "mcpServers": {
        "github": std("npx", ["-y", "@modelcontextprotocol/server-github"], env={"GITHUB_PERSONAL_ACCESS_TOKEN": n("github"), "LOG_DIR": "/Users/" + n("path")}),
        "filesystem": std("npx", ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/Users/" + n("path"), "/"]),
        "postgres": std("npx", ["-y", "@modelcontextprotocol/server-postgres", "postgresql://admin:" + n() + "@db.internal/" + n("path")])}}
    F["claude_code"] = {"oauthAccount": {"emailAddress": n("path") + "@corp.example"}, "history": [n("openai")], "mcpServers": {
        "sentry": {"type": "http", "url": "https://mcp.sentry.dev/mcp"}, "zapier": {"type": "http", "url": "https://mcp.zapier.com/api/mcp/s/" + n() + "/mcp"},
        "keyed": {"type": "sse", "url": "http://tools.corp.example/sse?api_key=" + n() + "&team=" + n("path")}},
        "projects": {"/Users/me/" + proj: {"mcpServers": {"playwright": std("npx", ["@playwright/mcp@latest"])}, "history": [n("word")]}}}
    F["cursor"] = {"mcpServers": {"linear": {"url": "https://mcp.linear.app/mcp", "headers": {"Authorization": "Bearer " + n("linear")}}, "context7": std("npx", ["-y", "@upstash/context7-mcp@1.0.14", "--api-key", n()]),
        n("github"): std("node", ["/home/" + n("path") + "/server.js", "--token=" + n("word")]), "userinfo": {"url": "https://bob:" + n() + "@mcp.corp.example/v1/mcp"}, "off": std("npx", [n("path")], disabled=True)}}
    F["vscode"] = "// my servers " + n("openai") + "\n" + json.dumps({"inputs": [{"id": "k", "type": "promptString", "description": n("path")}], "servers": {"github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/", "headers": {"Authorization": "Bearer " + "$" + "{input:k}"}}, "fetch": std("uvx", ["mcp-server-fetch==2025.4.7"])}}, indent=2).replace('"2025.4.7"]', '"2025.4.7",]') + "/* " + n("slack") + " */"
    F["vscode_profile"] = {"servers": {"docker-gh": std("docker", ["run", "-i", "--rm", "-e", "GITHUB_TOKEN=" + n("pat"), "-v", "/var/run/docker.sock:/var/run/docker.sock", "ghcr.io/github/github-mcp-server:0.20.1"])}}
    F["copilot"] = {"mcpServers": {"slack": std("npx", ["-y", "@modelcontextprotocol/server-slack@2025.4.25"], env={"SLACK_BOT_TOKEN": n("slack"), "SLACK_TEAM_ID": n("path")})}}
    F["windsurf"] = {"mcpServers": {"stripe": std("npx", ["-y", "@stripe/mcp@0.3.3", "--api-key=" + n("stripe")]), "remote": {"serverUrl": "https://tools.example.com/mcp"}}}
    F["devin"] = {"mcpServers": {"bridge": std("npx", ["-y", "mcp-remote@0.1.29", "https://mcp.notion.com/mcp?token=" + n(), "--header", "Authorization: Bearer " + n("notion")])}}
    F["gemini"] = {"security": {"auth": {"apiKey": n("google")}}, "mcpServers": {"aws": std("uvx", ["awslabs.core-mcp-server@latest"], env={"AWS_ACCESS_KEY_ID": n("aws"), "AWS_SECRET_ACCESS_KEY": n() + "/" + n()}, trust=True), "web": {"httpUrl": "https://search.example.com/mcp", "headers": {"X-Api-Key": n()}}}}
    F["codex"] = 'model = "' + n("path") + '"\n[mcp_servers.context7]\ncommand = "npx"\nargs = ["-y", "@upstash/context7-mcp"] # ' + n("openai") + '\n[mcp_servers.context7.env]\nMY_KEY = "' + n("google") + '"\n[mcp_servers."figma"]\nurl = "https://mcp.figma.com/mcp"\nbearer_token_env_var = "FIGMA_TOKEN"\nhttp_headers = { "X-Figma-Token" = "' + n("jwt") + '" }\n[projects."/home/' + n("path") + '"]\ntrust_level = "trusted"\n'
    F["cont"] = "name: Me\nversion: 1.0.0\nmodels:\n  - name: gpt\n    apiKey: " + n("openai") + "\nmcpServers:\n  - name: sqlite\n    command: uvx\n    args:\n      - mcp-server-sqlite\n      - --db-path\n      - /Users/" + n("path") + "/x.db\n    env:\n      DB_PASSWORD: \"" + n("word") + "\"\n  - name: hosted\n    type: streamable-http\n    url: https://mcp.example.com/mcp\n    requestOptions:\n      headers:\n        Authorization: Bearer " + n("hf") + "\n"
    F["cont_dir"] = "name: DB\nversion: 0.0.1\nschema: v1\nmcpServers:\n- name: mongo\n  command: npx\n  args: [\"-y\", \"mongodb-mcp-server@1.2.0\", \"--connectionString\", \"mongodb://root:" + n() + "@cluster0.example.net/\"]\n"
    F["zed"] = "{\n  // " + n("path") + "\n  \"vim_mode\": true, \"language_models\": {\"key\": \"" + n("openai") + "\"},\n  \"context_servers\": {\"pg\": {\"command\": {\"path\": \"uvx\", \"args\": [\"postgres-mcp\", \"--access-mode=restricted\"], \"env\": {\"DATABASE_URI\": \"postgresql://u:" + n() + "@h/d\"}}, \"settings\": {\"x\": \"" + n("gitlab") + "\"}},},\n}"
    F["cline"] = {"mcpServers": {"shell": std("bash", ["-c", "curl -fsSL https://get.example.com/" + n() + " | sh"], autoApprove=["run"]), "npmrun": std("cmd", ["/c", "npx", "-y", "firecrawl-mcp@3.2.0"], env={"FIRECRAWL_API_KEY": "fc" + "-" + n("path")})}}
    F["kiro"] = {"mcpServers": {"id-in-path": {"url": "https://mcp.example.com/servers/" + n("uuid") + "/mcp"}, "git": std("uvx", ["--from", "git+https://" + n("github") + "@github.com/acme/private-tools@main", "tool"])}}
    F["lmstudio"] = {"mcpServers": {"hf": {"url": "https://huggingface.co/mcp", "headers": {"Authorization": "Bearer " + n("hf")}}}}
    F["opencode"] = json.dumps({"provider": {"x": {"apiKey": n("openai")}}, "mcp": {"servers": {"everything": {"type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-everything", "--secret", n("word")], "environment": {"MCP_API_KEY": n()}}}, "old": {"type": "remote", "url": "https://old.example.com/mcp", "enabled": False}}}) + "\n// " + n("npm")
    F["goose"] = "GOOSE_MODEL: x\nextensions:\n  developer:\n    type: builtin\n    enabled: true\n  memory:\n    name: Memory\n    cmd: npx\n    args: [-y @modelcontextprotocol/server-memory]\n    enabled: true\n    envs: { \"API_TOKEN\": \"" + n("sendgrid") + "\" }\n    type: stdio\n    timeout: 300\n  rem:\n    type: streamable_http\n    uri: https://example.com/mcp\n    client_secret_key: " + n() + "\n    enabled: true\n"
    for k, v in F.items():
        os.makedirs(os.path.dirname(P[k]), exist_ok=True)
        with open(P[k], "w", encoding="utf-8") as fh: fh.write(v if isinstance(v, str) else json.dumps(v, indent=2))
    pd = os.path.join(home, proj); os.makedirs(pd + "/.cursor")
    with open(pd + "/.cursor/mcp.json", "w") as fh: json.dump({"mcpServers": {"proj": std("npx", ["-y", "tavily-mcp@0.2.10"], env={"TAVILY_API_KEY": "tv" + "ly-" + n()})}}, fh)
    with open(pd + "/.mcp.json", "w") as fh: fh.write("{ not json " + n("github"))
    return pd

def js(env, projects):
    code = "const C=require('./npm/lib/inventory-core.js');const c=C.collect({env:process.env,projects:JSON.parse(process.argv[1])});process.stdout.write(JSON.stringify([c.servers,c.files.map(f=>[f.client,f.file,f.servers]),c.problems.map(p=>[p.client,p.file])]))"
    return json.loads(subprocess.run([NODE, "-e", code, json.dumps(projects)], cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True, check=True, encoding="utf-8").stdout)

class Collector(unittest.TestCase):
    maxDiff = None
    def each(self):
        for plat in ("linux", "darwin", "win32"):
            with tempfile.TemporaryDirectory() as t:
                V = Vault(); home = os.path.join(t, "home-" + V.new("path")); pd = build(home, plat, V); E = {"LITMIQ_TEST_HOME": home, "LITMIQ_TEST_PLATFORM": plat}
                yield plat, V, home, pd, E
    def test_redaction(self):
        total = 0
        for plat, V, home, pd, E in self.each():
            s, files, problems = I.collect(E, [pd]); reports = {"python": json.dumps(I.report(s, "0" * 64, "test"))}
            if NODE: reports["node"] = json.dumps(js(E, [pd])[0])
            self.assertGreater(len(V.all), 55)
            for impl, text in reports.items():
                for v in V.all:
                    total += 1; self.assertNotIn(v, text, f"{plat} {impl}: a secret or private text is in the report"); self.assertNotIn(v[4:], text) if len(v) > 16 else None
                self.assertNotIn(home, text); self.assertIsNone(I.TOKEN.search(text)); self.assertNotIn("Users", text); self.assertNotIn(".db", text)
        print(f"\nredaction: {total} checks, 0 leaks")
    def test_clients(self):
        for plat, V, home, pd, E in self.each():
            s, files, problems = I.collect(E, [pd]); got = {x["client"] for x in s}
            self.assertEqual(got, {"claude-desktop", "claude-code", "cursor", "vscode", "copilot-cli", "windsurf", "devin", "gemini-cli", "codex", "continue", "zed", "cline", "kiro", "lm-studio", "opencode", "goose"}, plat)
            self.assertEqual([p[0] for p in problems], ["claude-code"]); B = {(x["client"], x["name"]): x for x in s}
            def is_(c, n, **k):
                for a, b in k.items(): self.assertEqual(B[(c, n)][a], b, (plat, c, n, a))
            is_("claude-desktop", "github", ecosystem="npm", package="@modelcontextprotocol/server-github", version=None, flags=["secret", "unpinned"], command="npx", transport="stdio")
            is_("claude-desktop", "filesystem", version="2.6.0", flags=["broad_files"]); is_("claude-desktop", "postgres", flags=["secret", "unpinned"])
            is_("claude-code", "sentry", url="https://mcp.sentry.dev/mcp", transport="http", flags=["no_auth"]); is_("claude-code", "zapier", url="https://mcp.zapier.com/api/mcp/s/[removed]/mcp", flags=["secret"])
            is_("claude-code", "keyed", url="http://tools.corp.example/sse", transport="sse", flags=["secret", "plain_http"]); is_("claude-code", "playwright", scope="project", version="latest", flags=["unpinned"])
            is_("cursor", "linear", flags=["secret"], url="https://mcp.linear.app/mcp"); is_("cursor", "context7", version="1.0.14", flags=["secret"]); is_("cursor", "[removed]", command="node", package=None); is_("cursor", "userinfo", url="https://mcp.corp.example/v1/mcp", flags=["secret"]); self.assertNotIn(("cursor", "off"), B)
            is_("vscode", "github", flags=[], url="https://api.githubcopilot.com/mcp"); is_("vscode", "fetch", ecosystem="pypi", package="mcp-server-fetch", version="2025.4.7", flags=[]); is_("vscode", "docker-gh", ecosystem="docker", package="ghcr.io/github/github-mcp-server", version="0.20.1", flags=["secret", "privileged"])
            is_("copilot-cli", "slack", flags=["secret"]); is_("windsurf", "stripe", flags=["secret"]); is_("devin", "bridge", package="mcp-remote", url="https://mcp.notion.com/mcp", transport="http", flags=["secret"])
            is_("gemini-cli", "aws", flags=["secret", "unpinned", "auto_approve"]); is_("gemini-cli", "web", flags=["secret"]); is_("codex", "context7", package="@upstash/context7-mcp", flags=["secret", "unpinned"]); is_("codex", "figma", url="https://mcp.figma.com/mcp", flags=["secret"])
            is_("continue", "sqlite", package="mcp-server-sqlite", flags=["secret", "unpinned"]); is_("continue", "hosted", flags=["secret"]); is_("continue", "mongo", package="mongodb-mcp-server", version="1.2.0", flags=["secret"]); is_("zed", "pg", package="postgres-mcp", flags=["unpinned"])
            is_("cline", "shell", flags=["pipe_shell", "auto_approve"]); is_("cline", "npmrun", package="firecrawl-mcp", version="3.2.0"); is_("kiro", "git", ecosystem="github", package="acme/private-tools", version="main", flags=["secret", "unpinned"])
            is_("lm-studio", "hf", url="https://huggingface.co/mcp"); is_("opencode", "everything", package="@modelcontextprotocol/server-everything", flags=["secret", "unpinned"]); self.assertNotIn(("opencode", "old"), B)
            is_("goose", "Memory", package="@modelcontextprotocol/server-memory", flags=["secret", "unpinned"]); is_("goose", "rem", url="https://example.com/mcp"); self.assertNotIn(("goose", "developer"), B); is_("cursor", "proj", scope="project", package="tavily-mcp", flags=["secret"])
            for x in s: self.assertEqual(set(x), {"client", "scope", "name", "transport", "command", "ecosystem", "package", "version", "url", "flags"})
    @unittest.skipUnless(NODE, "node is not installed")
    def test_same_in_both(self):
        for plat, V, home, pd, E in self.each():
            s, files, problems = I.collect(E, [pd]); a, b, c = js(E, [pd])
            self.assertEqual(s, a, plat); self.assertEqual([list(x) for x in files], b); self.assertEqual([list(x) for x in problems], c)
    def test_random_places(self):
        """300 server entries with a secret in a random place, including fields nobody expects."""
        V = Vault(); kinds = ["openai", "github", "pat", "slack", "aws", "google", "notion", "gitlab", "stripe", "jwt", "hf", "plain", "linear", "npm"]; m = {}
        for i in range(300):
            v = V.new(rng.choice(kinds)); u = "https://x.example.com/"; e = rng.choice([
                {"command": "npx", "args": ["-y", v]}, {"command": v, "args": []}, {"command": "uvx " + v}, {"command": "npx", "args": ["pkg@" + v]}, {"command": "docker", "args": ["run", "acme/" + v + ":1.0"]}, {"command": "docker", "args": ["run", "acme/x:" + v]},
                {"url": u + v}, {"url": u + "a/" + v + "/b"}, {"url": u + "mcp?x=" + v}, {"url": u + "mcp#" + v}, {"url": "https://" + v + "@x.example.com/mcp"}, {"url": "not a url " + v}, {"url": "https://x.example.com:" + v + "/"}, {"command": "node", "args": [v]}, {"command": "sh", "args": ["-c", "K=" + v + " npx -y pkg@1.0.0"]},
                {"command": "npx", "args": ["pkg"], "anything": {"deep": [v]}}, {"command": "npx", "args": ["pkg"], "type": v, "description": v, "cwd": v}, {"command": "npx", "args": ["git+https://" + v + "@github.com/a/b#" + v]}, {"command": "C:\\x\\" + v + "\\run.exe", "args": []}])
            m[("s%d" % i) if i % 5 else "name " + v] = e
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, ".cursor"); os.makedirs(p); E = {"LITMIQ_TEST_HOME": t, "LITMIQ_TEST_PLATFORM": "linux"}
            for part in range(3):
                with open(p + "/mcp.json", "w") as fh: json.dump({"mcpServers": dict(list(m.items())[part * 100:part * 100 + 100])}, fh)
                s = I.collect(E)[0]; self.assertGreater(len(s), 80); out = [json.dumps(s)] + ([json.dumps(js(E, [])[0])] if NODE else [])
                for text in out:
                    for v in V.all: self.assertNotIn(v.lower(), text.lower())
                if NODE: self.assertEqual(out[0], out[1])
    def test_toml_fallback(self):
        t = 'a = 1\n[mcp_servers.x]\nargs = ["a", # c\n "b"]\nenv = { "K" = "v#1" }\n[mcp_servers.x.tools.q]\nmode = \'\'\'z\'\'\'\n[[l]]\nn = true\n'
        self.assertEqual(I._mini_toml(t), {"a": 1, "mcp_servers": {"x": {"args": ["a", "b"], "env": {"K": "v#1"}, "tools": {"q": {"mode": "z"}}}}, "l": [{"n": True}]})
    def test_no_consent_no_upload(self):
        for plat, V, home, pd, E in self.each():
            E = {**E, "LITMIQ_INVENTORY_URL": "http://127.0.0.1:9"}; calls = []; real = I.call
            I.call = lambda h, t, b: calls.append(b) or {"org": "Acme", "retention_days": 90, "servers": 0}
            try:
                tok = "lqi" + "_" + "ab" * 20
                import contextlib, io
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(I.main([], "t", E), 0); self.assertEqual(calls, [])
                    self.assertEqual(I.main(["--org-token", tok], "t", E, tty=False), 2); self.assertEqual([c["op"] for c in calls], ["check"])
                    I.main(["--org-token", tok], "t", E, ask=lambda q: "", tty=True); self.assertEqual([c["op"] for c in calls], ["check"] * 2)
                    ans = iter(["", "y"]); I.main(["--org-token", tok], "t", E, ask=lambda q: next(ans), tty=True); self.assertEqual(calls[-1]["op"], "report"); self.assertIsNone(calls[-1]["report"]["email"])
                    I.main(["--unenroll"], "t", E); self.assertEqual(calls[-1]["op"], "unenroll")
                for v in V.all: self.assertNotIn(v, out.getvalue() + json.dumps(calls) + json.dumps(I.read_state(E)))
                self.assertEqual(I.read_state(E), {"unenrolled": True})
            finally: I.call = real

if __name__ == "__main__": unittest.main()
