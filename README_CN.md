# mcpleash

> **一条命令给任意第三方 stdio MCP 服务戴上只读安全项圈：自动隐藏危险工具、拦截 SQL 写操作 / 路径穿越 / Shell 注入 / SSRF、实时脱敏泄露密钥、安全截断超大响应并落盘 JSONL 审计日志——纯 Go 零外部依赖。**

在 **Claude Code**、**Claude Desktop**、**Cursor**、**Windsurf** 或 **Codex** 中接入社区 MCP 服务时，只需在原命令前套一层 `mcpleash wrap --read-only -- <mcp-cmd>`，即可零侵入地实现读写隔离与上下文防护。

## 核心特性

- **透明 `tools/list` 工具裁剪**：支持 `--read-only`、`--allow-tools`、`--deny-tools` 通配符规则，危险工具直接对 LLM 隐身，若被强行调用返回标准 JSON-RPC `-32001` 拒绝。
- **四重参数护栏**：实时拦截 SQL 写语句（`DROP`/`DELETE`/`UPDATE`/`INSERT`）、路径穿越（`../`、`/etc/shadow`）、Shell 注入与内网/云元数据 SSRF（`169.254.169.254`）。
- **响应脱敏与 UTF-8 安全截断**：自动将返回文本中的 API Key / GitHub / AWS / JWT 替换为脱敏标记，并按 `--max-output-bytes` 安全截断防止撑爆上下文窗口。
- **JSONL 审计日志**：通过 `--audit-log` 记录每次 `tools/call` 的时间、工具名、放行/拦截结论、原因、耗时与脱敏状态。

## 快速开始

```bash
go install github.com/zhaizhoux/mcpleash/cmd/mcpleash@latest

# 运行 100% 离线实时防火墙演示
mcpleash demo

# 给任意 stdio MCP 套上只读防火墙
mcpleash wrap --read-only --audit-log /tmp/mcp-audit.jsonl -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
