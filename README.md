# mcpleash

> **Put any untrusted stdio MCP server on a read-only security leash in one command — hide dangerous tools, block SQL mutations / path traversal / shell injection / SSRF, scrub leaked secrets, cap oversized responses, and write a JSONL audit trail with zero dependencies.**

Third-party stdio MCP servers (`postgres`, `github`, `filesystem`, community servers) expose powerful write/delete/shell tools directly to AI coding agents inside **Claude Code**, **Claude Desktop**, **Cursor**, **Windsurf**, and **Codex**.

**`mcpleash`** is a zero-dependency Go 1.22+ transparent stdio JSON-RPC proxy that wraps any MCP server command (`mcpleash wrap --read-only -- <cmd>`) without changing client config structure or modifying the upstream server.

## Why `mcpleash`?

| Risk with Raw Stdio MCP Servers | With `mcpleash wrap` |
|---|---|
| Agent sees & invokes destructive tools (`delete_*`, `drop_*`, `run_shell`) | Hidden from `tools/list` AND blocked (`-32001`) if called directly |
| SQL `DROP TABLE` / `DELETE FROM` inside a generic `query_sql` tool | `--read-only` inspects tool arguments and blocks SQL write statements |
| Path traversal (`../../etc/passwd`), shell `$(...)`, SSRF (`169.254.169.254`) | Blocked deterministically before reaching the upstream MCP server |
| Upstream MCP leaks `sk-*` / `ghp_*` / AWS keys or dumps 500 KB into context | Scrubs credentials in-flight & UTF-8 truncates responses above `--max-output-bytes` |
| Zero visibility into what tools the agent actually called | `--audit-log` appends structured JSONL entries for every `tools/call` |

## Install

```bash
go install github.com/zhaizhoux/mcpleash/cmd/mcpleash@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/mcpleash.git
cd mcpleash
go build -o mcpleash ./cmd/mcpleash
```

## Quick Start

Run the built-in 100% offline live stdio MCP firewall demo:

```bash
mcpleash demo
```

Real output:

```text
mcpleash — Transparent Stdio MCP Firewall Demo (--read-only)
=============================================================
Tools Discovered : 5 upstream -> 3 visible (2 dangerous hidden)
Tool Calls       : 1 ALLOWED | 3 BLOCKED
Response Hygiene : 1 secrets scrubbed | 1 oversized outputs truncated

JSONL Audit Trail
-------------------------------------------------------------
  [DENY ] query_sql       SQL mutation statement blocked by --read-only policy
  [DENY ] delete_user     tool "delete_user" blocked by --read-only policy (*delete*)
  [DENY ] fetch_doc       internal/metadata SSRF target blocked
  [ALLOW] query_sql       scrubbed=true truncated=true bytes=246
```

## Drop-In `.mcp.json` Usage

Wrap any MCP server in Claude Code, Cursor, or Windsurf by prefixing its command with `mcpleash wrap`:

```json
{
  "mcpServers": {
    "postgres-readonly": {
      "command": "mcpleash",
      "args": [
        "wrap",
        "--read-only",
        "--max-output-bytes", "32768",
        "--audit-log", "/tmp/mcp-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgres://..."
      ]
    }
  }
}
```

## Architecture

```text
mcpleash/
├── cmd/mcpleash/          # CLI entrypoint (wrap, demo, _mock-mcp)
├── internal/leash/
│   ├── policy.go          # Read-only globs, allow/deny filters, SQL/path/shell/SSRF guards & secret scrubber
│   ├── proxy.go           # Concurrent bidirectional stdio JSON-RPC 2.0 proxy & JSONL auditor
│   └── proxy_test.go      # Unit tests (77.9% coverage, -race verified)
└── scripts/smoke.sh       # End-to-end compiled binary & child-process wrap verification
```

## License

MIT — see [LICENSE](LICENSE).
