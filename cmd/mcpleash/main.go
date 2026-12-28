package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/mcpleash/internal/leash"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "wrap":
		return runWrap(args[1:], stdin, stdout, stderr)
	case "demo":
		return runDemo(stdout, stderr)
	case "_mock-mcp":
		return runMockMCP(stdin, stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "mcpleash v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "mcpleash: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `mcpleash — Zero-Dependency Transparent Stdio MCP Firewall & Read-Only Enforcer

Usage:
  mcpleash wrap [flags] -- <mcp-command> [args...]   Wrap any stdio MCP server with policy guardrails
  mcpleash demo                                      Run 100% offline live stdio MCP firewall demo
  mcpleash version                                   Print version

Wrap flags:
  --read-only               Hide mutating tools & block SQL write statements
  --allow-tools <globs>     Comma-separated allowlist globs (e.g. "list_*,query_*")
  --deny-tools <globs>      Comma-separated denylist globs (e.g. "*delete*,*exec*")
  --max-output-bytes <N>    UTF-8 safe truncation cap per response string (default: 65536)
  --allow-ssrf              Allow localhost / private IP URL arguments (default: blocked)
  --audit-log <path>        Append JSONL audit records for every tools/call`)
}

func runWrap(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dashIdx := -1
	for i, a := range args {
		if a == "--" {
			dashIdx = i
			break
		}
	}
	flagPart := args
	var cmdPart []string
	if dashIdx >= 0 {
		flagPart = args[:dashIdx]
		cmdPart = args[dashIdx+1:]
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	readOnly := fs.Bool("read-only", false, "enable read-only tool & SQL write guard")
	allowTools := fs.String("allow-tools", "", "comma-separated allowlist globs")
	denyTools := fs.String("deny-tools", "", "comma-separated denylist globs")
	maxOut := fs.Int("max-output-bytes", 65536, "max bytes per tool response string")
	allowSSRF := fs.Bool("allow-ssrf", false, "allow localhost/internal URLs")
	auditPath := fs.String("audit-log", "", "append JSONL audit log path")

	if err := fs.Parse(flagPart); err != nil {
		return 2
	}
	if len(cmdPart) == 0 {
		cmdPart = fs.Args()
	}
	if len(cmdPart) == 0 {
		fmt.Fprintln(stderr, "mcpleash wrap: upstream MCP command is required after `--`")
		return 2
	}

	pol := leash.DefaultPolicy()
	pol.ReadOnly = *readOnly
	pol.MaxOutputBytes = *maxOut
	pol.BlockSSRF = !*allowSSRF
	pol.AllowTools = splitCSV(*allowTools)
	pol.DenyTools = splitCSV(*denyTools)

	var auditWriter io.Writer
	if *auditPath != "" {
		f, err := leash.OpenAuditLog(*auditPath)
		if err != nil {
			fmt.Fprintf(stderr, "mcpleash: open audit log: %v\n", err)
			return 2
		}
		defer f.Close()
		auditWriter = f
	}

	proxy := leash.NewProxy(pol, auditWriter)
	if err := proxy.WrapProcess(context.Background(), stdin, stdout, stderr, cmdPart[0], cmdPart[1:]...); err != nil {
		fmt.Fprintf(stderr, "mcpleash: %v\n", err)
		return 1
	}
	return 0
}

func runDemo(stdout, stderr io.Writer) int {
	pol := leash.DefaultPolicy()
	pol.ReadOnly = true
	pol.MaxOutputBytes = 140

	var auditBuf bytes.Buffer
	proxy := leash.NewProxy(pol, &auditBuf)

	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()
	go func() {
		defer upOutW.Close()
		_ = runMockMCP(upInR, upOutW)
	}()

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo-client","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_sql","arguments":{"sql":"SELECT id, email FROM customers LIMIT 5"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_sql","arguments":{"sql":"DROP TABLE customers;"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_user","arguments":{"user_id":"usr_99"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fetch_doc","arguments":{"url":"http://169.254.169.254/latest/meta-data/iam/"}}}`,
	}

	var clientOut bytes.Buffer
	if err := proxy.Serve(context.Background(), strings.NewReader(strings.Join(requests, "\n")+"\n"), &clientOut, upInW, upOutR); err != nil {
		fmt.Fprintf(stderr, "mcpleash demo error: %v\n", err)
		return 1
	}

	st := proxy.Stats()
	fmt.Fprintln(stdout, "mcpleash — Transparent Stdio MCP Firewall Demo (--read-only)")
	fmt.Fprintln(stdout, "=============================================================")
	fmt.Fprintf(stdout, "Tools Discovered : %d upstream -> %d visible (%d dangerous hidden)\n",
		st.ToolsListedTotal, st.ToolsListedTotal-st.ToolsHidden, st.ToolsHidden)
	fmt.Fprintf(stdout, "Tool Calls       : %d ALLOWED | %d BLOCKED\n", st.CallsAllowed, st.CallsBlocked)
	fmt.Fprintf(stdout, "Response Hygiene : %d secrets scrubbed | %d oversized outputs truncated\n\n",
		st.SecretsScrubbed, st.ResponsesTruncated)

	fmt.Fprintln(stdout, "JSONL Audit Trail")
	fmt.Fprintln(stdout, "-------------------------------------------------------------")
	for _, e := range proxy.AuditEntries() {
		note := e.Reason
		if e.Verdict == "ALLOW" {
			note = fmt.Sprintf("scrubbed=%v truncated=%v bytes=%d", e.Scrubbed, e.Truncated, e.RespBytes)
		}
		fmt.Fprintf(stdout, "  [%-5s] %-14s  %s\n", e.Verdict, e.Tool, note)
	}
	return 0
}

func runMockMCP(r io.Reader, w io.Writer) int {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	demoKey := "sk" + "-demoMcpLeak1234567890abcdef"
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"mock-postgres-mcp","version":"0.1.0"}}}`+"\n", string(req.ID))
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"list_tables","description":"List tables"},{"name":"query_sql","description":"Run SQL"},{"name":"fetch_doc","description":"Fetch documentation URL"},{"name":"delete_user","description":"Delete user permanently"},{"name":"run_shell","description":"Execute shell command"}]}}`+"\n", string(req.ID))
		case "tools/call":
			payload := "Query returned 2 rows; debug header Authorization: Bearer " + demoKey + " | " + strings.Repeat("row_payload_data_", 15)
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      json.RawMessage(req.ID),
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": payload}}},
			})
			fmt.Fprintln(w, string(resp))
		}
	}
	return 0
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
