# litmiq-scan

Command-line security scan for public MCP server and AI agent repositories, powered by [Litmiq](https://litmiq.com/). It grades a repository from A+ to F and exits with code 1 when the score is below a threshold (default 70) or a critical finding is present.

```bash
npx litmiq-scan modelcontextprotocol/servers
npx litmiq-scan https://github.com/owner/repo --json
npx litmiq-scan .            # local directory, requires python3
```

| Option | Description |
| --- | --- |
| `--threshold N` | Minimum passing score, 0 to 100 (default 70) |
| `--json` | Print the full JSON scorecard |
| `--sarif` | Print SARIF 2.1.0 results |
| `--json-out FILE` | Write the JSON scorecard to FILE |
| `--sarif-out FILE` | Write SARIF 2.1.0 to FILE for GitHub code scanning |
| `--allow-critical` | Do not fail on critical findings |
| `--no-fail` | Always exit 0 |

Public GitHub repositories are scanned through the free, keyless Litmiq scan API (`https://litmiq.com/api/scan`). Local directories are scanned with the bundled open source scanner, which needs Python 3.

Findings are static pattern-based review signals, not proof of exploitability and not a certification.

## MCP servers on this computer

`litmiq inventory` lists the MCP servers in the AI apps on this computer. Nothing is sent without an enrollment token from your company and your yes. Every field is listed in [INVENTORY.md](https://github.com/litmiq/mcp-security-scanner/blob/main/INVENTORY.md).

- Integrations: https://litmiq.com/integrations
- Security Index: https://litmiq.com/directory/
- Source: https://github.com/litmiq/mcp-security-scanner

MIT License
