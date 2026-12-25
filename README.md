# Litmiq Agent & MCP Security Scan

Static security scan for MCP servers and AI agents, usable as a command-line tool or a GitHub Action. It grades a repository from A+ to F and can fail CI when the score drops below a threshold or a critical finding is present.

Maintained by [Litmiq](https://litmiq.com/). Docs: [litmiq.com/github-action](https://litmiq.com/github-action/).

Findings are pattern-based review signals, not proof of exploitability and not a certification. The scanner never executes the code it reads.

## What it checks

- Command and code execution surfaces (subprocess, child_process, eval, exec, shell commands)
- Prompt injection and tool-input surfaces
- Credential and secret exposure patterns
- Unrestricted file, network and SSRF surfaces, servers bound to 0.0.0.0
- Deprecated model references
- Supply-chain and governance hygiene (SECURITY.md, license)

It reads TypeScript, JavaScript, Python and Go source plus repository metadata. Python 3 standard library only, no dependencies.

## GitHub Action

```yaml
name: Litmiq security scan
on: [push, pull_request]
permissions:
  contents: read
jobs:
  litmiq:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: litmiq/mcp-security-scanner@v1
        with:
          threshold: "70"   # 88 for grade A, 95 for A+
```

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Local path to scan |
| `repo` | `` | Optional public GitHub repository (`owner/repo`) to scan instead of the local path |
| `threshold` | `70` | Minimum passing score (0-100) |
| `fail-on-critical` | `true` | Fail if any critical finding is present |
| `github-token` | `` | Token used only when scanning a remote repo via `repo` |

Outputs: `score`, `grade`, `critical`. The action writes `litmiq-report.json`, `litmiq-report.md` and `litmiq-badge.svg`, and adds the report to the job summary.

## Command line

```bash
python3 litmiq_scan.py . --threshold 70 --format all --md-out litmiq-report.md
python3 litmiq_scan.py --repo modelcontextprotocol/servers --no-fail
```

Exit code 1 means the score is below the threshold or a critical finding is present (unless `--allow-critical` or `--no-fail`).

## More from Litmiq

- Free web scanner: https://litmiq.com/
- Security Index of public MCP server and AI agent repos: https://litmiq.com/directory/
- Benchmark report: https://litmiq.com/report/mcp-security-2026/
- MCP security checklist: https://litmiq.com/mcp-security-checklist/
- Remote MCP server (no key needed): https://litmiq.com/api/mcp

## License

MIT
