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

## pre-commit hook for MCP configs and manifests

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/litmiq/mcp-security-scanner
    rev: v1.3.0
    hooks:
      - id: litmiq-mcp-scan
```

`litmiq-mcp-scan` reads the changed MCP configs (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) and manifests (`package.json`, `pyproject.toml`, `requirements*.txt`). It works offline and sends nothing anywhere. A commit is blocked when a finding is high or critical. Change that with `args: [--fail-on, medium]`.

| Rule | Severity | Pattern |
| --- | --- | --- |
| MCP-CFG-001 | critical | Secret in plain text in env, headers, arguments or a URL (the value is never printed) |
| MCP-CFG-002 | high | Remote server over plain http |
| MCP-CFG-003 | critical | Command that downloads a script and pipes it to a shell |
| MCP-CFG-004 | medium | npx, uvx or similar without an exact version |
| MCP-CFG-005 | high | Container with --privileged, the Docker socket or the whole host disk |
| MCP-CFG-006 | high | Filesystem server with access to a whole home folder or disk |
| MCP-CFG-007 | high | Every tool approved automatically |
| MCP-DEP-001 | low | Dependency that accepts any version |
| MCP-DEP-002 | medium | Dependency from a repository without a fixed commit |
| MCP-DEP-003 | critical | Install script that pipes a download to a shell |

The older `litmiq-scan` hook grades the source code of the whole repository. You can use both. Without pre-commit, run `litmiq-mcp-scan` in a project folder.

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
| `pr-comment` | `false` | Post one pull request comment and update it on each push |
| `upload-sarif` | `false` | Upload the results to GitHub code scanning |
| `github-token` | `` | Token used only when scanning a remote repo via `repo` |

Outputs: `score`, `grade`, `critical`, `sarif`. The action writes `litmiq-report.json`, `litmiq-report.md`, `litmiq-badge.svg` and `litmiq-results.sarif`, and adds the report to the job summary.

### Pull request comments and code scanning

Both are off by default. Turn them on and give the job the permissions they need:

```yaml
name: Litmiq security scan
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write     # for pr-comment
  security-events: write   # for upload-sarif
jobs:
  litmiq:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: litmiq/mcp-security-scanner@v1
        with:
          pr-comment: "true"
          upload-sarif: "true"
```

The comment shows the grade, the change against the base branch, and which findings are new or no longer present. Later pushes update the same comment. It never quotes source lines, because a finding can sit next to a secret.

Pull requests from forks get a read-only token, so the comment and the upload are skipped there and the scan still runs. Code scanning is free for public repositories. Private repositories need GitHub Code Security.

## Command line

```bash
python3 litmiq_scan.py . --threshold 70 --format all --md-out litmiq-report.md
python3 litmiq_scan.py --repo modelcontextprotocol/servers --no-fail
```

Exit code 1 means the score is below the threshold or a critical finding is present (unless `--allow-critical` or `--no-fail`).

Install from this repository (Python 3.9 or newer, no dependencies):

```bash
pip install "litmiq @ git+https://github.com/litmiq/mcp-security-scanner@v1.3.0"
litmiq-scan .                                  # scan the current directory
litmiq-scan modelcontextprotocol/servers       # scan a public GitHub repository
litmiq-scan owner/repo --remote                # scan through the public Litmiq API
litmiq-scan . --format sarif --sarif-out litmiq-results.sarif
```

With Node.js 18 or newer, the npm package scans public GitHub repositories through the free Litmiq scan API, and local directories with the bundled scanner (needs Python 3):

```bash
npx --package=https://github.com/litmiq/mcp-security-scanner/releases/download/v1.3.0/litmiq-scan-1.3.0.tgz litmiq-scan modelcontextprotocol/servers
```

The Python package installs both `litmiq` and `litmiq-scan`, which run the same scanner.

## List the MCP servers on a computer

`litmiq inventory` lists the MCP servers set up in Claude, Cursor, VS Code, Codex, Gemini CLI and other AI apps on a computer, with risky settings marked. It sends nothing unless your company gave you an enrollment token and you agree to the report it shows. Values of environment variables, headers, tokens, arguments and file paths are never sent. See [INVENTORY.md](INVENTORY.md) for every field, and for a company rollout.

```bash
npx -y --package=https://github.com/litmiq/mcp-security-scanner/releases/download/v1.3.0/litmiq-scan-1.3.0.tgz litmiq inventory
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/litmiq/mcp-security-scanner
    rev: v1.3.0
    hooks:
      - id: litmiq-scan
```

To change the threshold, override the entry: `entry: litmiq-scan . --threshold 88`.

## GitLab CI/CD

```yaml
include:
  - remote: https://raw.githubusercontent.com/litmiq/gitlab-ci-litmiq/v1.0.0/templates/scan.yml
```

Findings appear in the merge request's Code Quality widget, and a SAST report is saved for GitLab Ultimate. Settings and details: [litmiq/gitlab-ci-litmiq](https://github.com/litmiq/gitlab-ci-litmiq).

## Docker

```bash
docker run --rm -v "$PWD:/src" ghcr.io/litmiq/mcp-security-scanner .
docker run --rm ghcr.io/litmiq/mcp-security-scanner --repo modelcontextprotocol/servers
```

## Slack and Discord notifications

The GitHub Action can post the scan summary to a Slack or Discord incoming webhook. Store the webhook URL as a repository secret.

```yaml
      - uses: litmiq/mcp-security-scanner@v1
        with:
          threshold: "70"
          slack-webhook: ${{ secrets.SLACK_WEBHOOK_URL }}
          discord-webhook: ${{ secrets.DISCORD_WEBHOOK_URL }}
          notify-on: failure   # or "always"
```

Only `https://hooks.slack.com/` and `https://discord.com/api/webhooks/` URLs are used, and a failed notification never fails the build.

## More from Litmiq

- Free web scanner: https://litmiq.com/
- Security Index of public MCP server and AI agent repos: https://litmiq.com/directory/
- Benchmark report: https://litmiq.com/report/mcp-security-2026/
- MCP security checklist: https://litmiq.com/mcp-security-checklist/
- Remote MCP server (no key needed): https://litmiq.com/api/mcp

## License

MIT
