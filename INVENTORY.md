# Litmiq inventory

`litmiq inventory` lists the MCP servers set up in the AI apps on a computer. Without a token it only prints the list and sends nothing. With an enrollment token from your company it shows the exact report, asks, and then sends it to your company's Litmiq workspace.

## For the person at the computer

```bash
# Node 18 or newer
npx -y --package=https://github.com/litmiq/mcp-security-scanner/releases/download/v1.3.0/litmiq-scan-1.3.0.tgz litmiq inventory
# Python 3.9 or newer, with uv
uvx --from "litmiq @ git+https://github.com/litmiq/mcp-security-scanner@v1.3.0" litmiq inventory
```

| Command | What it does |
| --- | --- |
| `litmiq inventory` | List the servers on this computer. Nothing is sent. |
| `litmiq inventory --json` | Print the exact report. Nothing is sent. |
| `litmiq inventory --org-token TOKEN` | Show the report, ask, then send it. |
| `--email you@company.com` | Add your work email. Without it the computer shows as unnamed. |
| `--project DIR` | Also read the MCP files in a project folder. |
| `--schedule daily` | Send the report by itself every day. `weekly` and `off` also work. Off unless you turn it on. Install the command first, because npx and uvx copies are temporary. |
| `--status`, `--show-last` | Show what is set up, and the last report that was sent. |
| `--unenroll` | Delete everything this computer sent, and stop. |

### What is sent

| Field | Example |
| --- | --- |
| `client`, `scope` | `cursor`, and `user`, `project` or `managed` |
| `name` | `github` |
| `transport`, `command` | `stdio`, `npx`. The command name only, without its folder. |
| `ecosystem`, `package`, `version` | `npm`, `@playwright/mcp`, `0.0.41` |
| `url` | `https://mcp.notion.com/mcp`. User, password, query, fragment and any part that looks like an id or key are cut. |
| `flags` | Yes or no for: secret in the config, no exact version, plain HTTP, no sign-in set, wide file access, privileged container, downloads and runs a script, runs tools without asking |
| `os`, `collector`, `managed` | `macOS`, `npm 1.3.0`, `false` |
| `machine` | A hash of a random ID made on this computer. It does not come from the hardware, the computer name or the user name. |
| `email`, `label` | Only if you typed them in or your company set them. |

### What is never sent

Values of environment variables and headers, keys, tokens, passwords, command arguments, file paths, file contents, prompts, chats, code, the computer name, the user name, and anything about how you use a tool.

Secrets are removed on your computer, before the report is made. The tool collects every value from `env`, `headers` and secret-looking arguments first and replaces it wherever it appears in a name, package or address. The server checks each field again and drops unknown fields. No filter can know every possible secret, so look at the preview before you send.

### Files it reads

Only the MCP part of these files is used: Claude Desktop, Claude Code (also `managed-mcp.json`), Cursor, VS Code with GitHub Copilot, Copilot CLI, Windsurf, Devin Desktop, Gemini CLI, Codex, Continue, Zed, Cline, Kiro, LM Studio, OpenCode and Goose. With `--project`: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and similar files in that folder. Extensions that keep their servers elsewhere are not seen. The list of paths is in [npm/lib/inventory-core.js](npm/lib/inventory-core.js).

The tool keeps its own ID, key and last report in `~/.litmiq/inventory.json`, readable by you only. The enrollment token is kept there only when you turn on a schedule.

## For the company

1. **Tell people first.** Say what is collected, why, who sees it, how long it is kept and how to leave. Litmiq gives you a notice to adapt under AI tools, Set up. In many places you need a legal basis, and sometimes a works council or a written agreement. Ask your counsel.
2. **Create an enrollment token** in [app.litmiq.com](https://app.litmiq.com/inventory/setup). A token can only add reports. It cannot read anything, and you can revoke it.
3. **Install the command** with your device management tool: `npm install -g https://github.com/litmiq/mcp-security-scanner/releases/download/v1.3.0/litmiq-scan-1.3.0.tgz`
4. **Put one file on each computer:**

| System | File |
| --- | --- |
| macOS | `/Library/Application Support/Litmiq/inventory.json` |
| Windows | `C:\ProgramData\Litmiq\inventory.json` |
| Linux | `/etc/litmiq/inventory.json` |

```json
{ "org_token": "lqi_YOUR_TOKEN", "allow_unenroll": true }
```

Optional keys: `email` and `label` (set them per computer), and `endpoint`. `allow_unenroll` is true unless you change it: a person who runs `--unenroll` then stays out. `LITMIQ_INVENTORY_CONFIG` points to another file, and `LITMIQ_ORG_TOKEN` can hold the token instead.

5. **Run `litmiq inventory --managed` once a day as the signed-in person**, not as root or SYSTEM, because the AI apps keep their settings in the person's home folder. In Intune use a script that runs with the logged-on credentials, in Jamf a LaunchAgent, on Linux a user timer. This mode sends without asking, so step 1 is not optional.

A report replaces the one before. A computer's data is deleted when it unenrolls, when an admin removes it, or when the retention time after its last report ends (90 days unless you change it).

## Limits

A grade covers the public source repository of a server, not the copy on a computer. "Not in the index" means unrated, not unsafe. The list shows what is set up, not what was used. Automatic runs with `--schedule` use launchd, systemd user timers or Windows Task Scheduler.
