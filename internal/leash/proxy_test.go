package leash

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestPolicyAllowDenyAndGuards(t *testing.T) {
	pol := DefaultPolicy()
	pol.ReadOnly = true
	pol.DenyTools = []string{"admin_*"}

	if ok, _ := pol.ToolAllowed("list_tables"); !ok {
		t.Fatalf("expected list_tables allowed")
	}
	if ok, _ := pol.ToolAllowed("delete_user"); ok {
		t.Fatalf("expected delete_user denied by read-only")
	}
	if ok, _ := pol.ToolAllowed("admin_reset"); ok {
		t.Fatalf("expected admin_reset denied by deny glob")
	}

	if ok, _ := pol.EvaluateCall("query_sql", json.RawMessage(`{"sql":"SELECT id FROM users"}`)); !ok {
		t.Fatalf("expected SELECT allowed")
	}
	if ok, _ := pol.EvaluateCall("query_sql", json.RawMessage(`{"sql":"DROP TABLE users;"}`)); ok {
		t.Fatalf("expected DROP TABLE blocked")
	}
	if ok, _ := pol.EvaluateCall("read_file", json.RawMessage(`{"path":"../../etc/passwd"}`)); ok {
		t.Fatalf("expected path traversal blocked")
	}
	if ok, _ := pol.EvaluateCall("fetch_doc", json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data"}`)); ok {
		t.Fatalf("expected SSRF metadata IP blocked")
	}
	if ok, _ := pol.EvaluateCall("lookup", json.RawMessage(`{"q":"$(whoami)"}`)); ok {
		t.Fatalf("expected shell injection blocked")
	}
}

func TestProxyEndToEndFilteringBlockingScrubbingAndAudit(t *testing.T) {
	pol := DefaultPolicy()
	pol.ReadOnly = true
	pol.MaxOutputBytes = 120

	var auditBuf bytes.Buffer
	proxy := NewProxy(pol, &auditBuf)

	// In-memory mock upstream MCP server connected via io.Pipe
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()

	fakeSecret := "sk" + "-liveSecretToken9876543210abcdef"
	go func() {
		defer upOutW.Close()
		sc := bufio.NewScanner(upInR)
		for sc.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(sc.Bytes(), &req)
			switch req.Method {
			case "tools/list":
				fmt.Fprintf(upOutW, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"list_tables"},{"name":"query_sql"},{"name":"delete_user"},{"name":"run_shell"}]}}`+"\n", string(req.ID))
			case "tools/call":
				bigPayload := "Row 1 token=" + fakeSecret + " " + strings.Repeat("abcdefghij", 20)
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(req.ID),
					"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": bigPayload}}},
				})
				fmt.Fprintln(upOutW, string(resp))
			}
		}
	}()

	clientScript := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_sql","arguments":{"sql":"SELECT * FROM accounts"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_sql","arguments":{"sql":"DELETE FROM accounts"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_user","arguments":{"id":"42"}}}`,
	}, "\n") + "\n"

	var clientOut bytes.Buffer
	if err := proxy.Serve(context.Background(), strings.NewReader(clientScript), &clientOut, upInW, upOutR); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	stats := proxy.Stats()
	if stats.ToolsListedTotal != 4 || stats.ToolsHidden != 2 {
		t.Fatalf("expected 4 total / 2 hidden tools, got %+v", stats)
	}
	if stats.CallsAllowed != 1 || stats.CallsBlocked != 2 {
		t.Fatalf("expected 1 allowed / 2 blocked calls, got %+v", stats)
	}
	if stats.SecretsScrubbed != 1 || stats.ResponsesTruncated != 1 {
		t.Fatalf("expected 1 scrubbed / 1 truncated response, got %+v", stats)
	}

	outStr := clientOut.String()
	if strings.Contains(outStr, fakeSecret) {
		t.Fatalf("leaked secret was NOT scrubbed from client output!")
	}
	if !strings.Contains(outStr, "[REDACTED_API_KEY]") || !strings.Contains(outStr, "truncated by mcpleash") {
		t.Fatalf("expected redaction & truncation markers in output:\n%s", outStr)
	}
	if !strings.Contains(outStr, `"code":-32001`) {
		t.Fatalf("expected JSON-RPC -32001 error for blocked calls:\n%s", outStr)
	}
	if len(proxy.AuditEntries()) != 3 || !strings.Contains(auditBuf.String(), `"verdict":"DENY"`) {
		t.Fatalf("expected 3 audit entries in JSONL log, got:\n%s", auditBuf.String())
	}
}
