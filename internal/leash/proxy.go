package leash

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// AuditEntry records a single tools/call decision in JSONL format.
type AuditEntry struct {
	Timestamp  string `json:"timestamp"`
	Tool       string `json:"tool"`
	Verdict    string `json:"verdict"` // ALLOW or DENY
	Reason     string `json:"reason,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Scrubbed   bool   `json:"scrubbed,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	RespBytes  int    `json:"resp_bytes,omitempty"`
}

// Stats tracks live session firewall counters.
type Stats struct {
	ToolsListedTotal   int `json:"tools_listed_total"`
	ToolsHidden        int `json:"tools_hidden"`
	CallsAllowed       int `json:"calls_allowed"`
	CallsBlocked       int `json:"calls_blocked"`
	SecretsScrubbed    int `json:"secrets_scrubbed"`
	ResponsesTruncated int `json:"responses_truncated"`
}

type pendingReq struct {
	method  string
	tool    string
	started time.Time
}

// Proxy transparently intercepts stdio JSON-RPC 2.0 traffic between MCP client and server.
type Proxy struct {
	policy  Policy
	auditW  io.Writer
	auditMu sync.Mutex

	mu      sync.Mutex
	pending map[string]pendingReq
	stats   Stats
	entries []AuditEntry
}

// NewProxy constructs a new stdio MCP firewall proxy.
func NewProxy(policy Policy, auditWriter io.Writer) *Proxy {
	return &Proxy{
		policy:  policy,
		auditW:  auditWriter,
		pending: make(map[string]pendingReq),
	}
}

// Stats returns a snapshot of proxy counters.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

// AuditEntries returns recorded audit log entries in memory.
func (p *Proxy) AuditEntries() []AuditEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]AuditEntry, len(p.entries))
	copy(out, p.entries)
	return out
}

// Serve runs bidirectional JSON-RPC proxying until clientIn or upOut reaches EOF or ctx cancels.
func (p *Proxy) Serve(ctx context.Context, clientIn io.Reader, clientOut io.Writer, upIn io.Writer, upOut io.Reader) error {
	var clientOutMu sync.Mutex
	writeClient := func(b []byte) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		if _, err := clientOut.Write(b); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte{'\n'})
		return err
	}

	var upInMu sync.Mutex
	writeUp := func(b []byte) error {
		upInMu.Lock()
		defer upInMu.Unlock()
		if _, err := upIn.Write(b); err != nil {
			return err
		}
		_, err := upIn.Write([]byte{'\n'})
		return err
	}

	errCh := make(chan error, 2)

	// Upstream -> Client goroutine
	go func() {
		sc := bufio.NewScanner(upOut)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			if ctx.Err() != nil {
				break
			}
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			out := p.handleUpstreamMessage(raw)
			if err := writeClient(out); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- sc.Err()
	}()

	// Client -> Upstream goroutine
	go func() {
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			if ctx.Err() != nil {
				break
			}
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			forward, blockedResp := p.handleClientMessage(raw)
			if blockedResp != nil {
				if err := writeClient(blockedResp); err != nil {
					errCh <- err
					return
				}
				continue
			}
			if forward != nil {
				if err := writeUp(forward); err != nil {
					errCh <- err
					return
				}
			}
		}
		if closer, ok := upIn.(io.Closer); ok {
			_ = closer.Close()
		}
		errCh <- sc.Err()
	}()

	// Wait for both pumps to finish
	var firstErr error
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// WrapProcess spawns a child MCP server command and proxies clientIn/clientOut through the firewall.
func (p *Proxy) WrapProcess(ctx context.Context, clientIn io.Reader, clientOut io.Writer, stderr io.Writer, command string, args ...string) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = stderr
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", command, err)
	}

	serveErr := p.Serve(ctx, clientIn, clientOut, upIn, upOut)
	waitErr := cmd.Wait()
	if serveErr != nil {
		return serveErr
	}
	if waitErr != nil && ctx.Err() == nil {
		// Child exiting normally after EOF on stdin is expected.
		if _, ok := waitErr.(*exec.ExitError); !ok {
			return waitErr
		}
	}
	return nil
}

func (p *Proxy) handleClientMessage(raw []byte) (forward []byte, blockedResp []byte) {
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw, nil
	}

	idKey := idString(msg.ID)
	switch msg.Method {
	case "tools/list":
		if idKey != "" {
			p.mu.Lock()
			p.pending[idKey] = pendingReq{method: "tools/list", started: time.Now()}
			p.mu.Unlock()
		}
		return raw, nil

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &params); err == nil {
			allowed, reason := p.policy.EvaluateCall(params.Name, params.Arguments)
			if !allowed {
				p.mu.Lock()
				p.stats.CallsBlocked++
				p.mu.Unlock()
				p.recordAudit(AuditEntry{
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Tool:      params.Name,
					Verdict:   "DENY",
					Reason:    reason,
				})
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(msg.ID),
					"error": map[string]any{
						"code":    -32001,
						"message": "mcpleash blocked tool call: " + reason,
					},
				})
				return nil, resp
			}
			p.mu.Lock()
			p.stats.CallsAllowed++
			if idKey != "" {
				p.pending[idKey] = pendingReq{method: "tools/call", tool: params.Name, started: time.Now()}
			}
			p.mu.Unlock()
		}
		return raw, nil

	default:
		return raw, nil
	}
}

func (p *Proxy) handleUpstreamMessage(raw []byte) []byte {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return raw
	}
	idKey := idString(env["id"])
	if idKey == "" {
		return raw
	}

	p.mu.Lock()
	req, ok := p.pending[idKey]
	if ok {
		delete(p.pending, idKey)
	}
	p.mu.Unlock()
	if !ok {
		return raw
	}

	switch req.method {
	case "tools/list":
		resRaw, hasResult := env["result"]
		if !hasResult {
			return raw
		}
		var resObj map[string]json.RawMessage
		if err := json.Unmarshal(resRaw, &resObj); err != nil {
			return raw
		}
		var tools []json.RawMessage
		if err := json.Unmarshal(resObj["tools"], &tools); err != nil {
			return raw
		}
		var kept []json.RawMessage
		hidden := 0
		for _, tRaw := range tools {
			var tMeta struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(tRaw, &tMeta); err != nil {
				kept = append(kept, tRaw)
				continue
			}
			if allowed, _ := p.policy.ToolAllowed(tMeta.Name); allowed {
				kept = append(kept, tRaw)
			} else {
				hidden++
			}
		}
		p.mu.Lock()
		p.stats.ToolsListedTotal += len(tools)
		p.stats.ToolsHidden += hidden
		p.mu.Unlock()

		keptBytes, _ := json.Marshal(kept)
		resObj["tools"] = keptBytes
		newRes, _ := json.Marshal(resObj)
		env["result"] = newRes
		out, err := json.Marshal(env)
		if err != nil {
			return raw
		}
		return out

	case "tools/call":
		resRaw, hasResult := env["result"]
		scrubbed, truncated := false, false
		if hasResult {
			var newRes json.RawMessage
			newRes, scrubbed, truncated = p.policy.ScrubAndTruncate(resRaw)
			env["result"] = newRes
		}
		p.mu.Lock()
		if scrubbed {
			p.stats.SecretsScrubbed++
		}
		if truncated {
			p.stats.ResponsesTruncated++
		}
		p.mu.Unlock()

		out, err := json.Marshal(env)
		if err != nil {
			out = raw
		}
		p.recordAudit(AuditEntry{
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			Tool:       req.tool,
			Verdict:    "ALLOW",
			DurationMS: time.Since(req.started).Milliseconds(),
			Scrubbed:   scrubbed,
			Truncated:  truncated,
			RespBytes:  len(out),
		})
		return out
	default:
		return raw
	}
}

func (p *Proxy) recordAudit(entry AuditEntry) {
	p.mu.Lock()
	p.entries = append(p.entries, entry)
	p.mu.Unlock()

	if p.auditW == nil {
		return
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	p.auditMu.Lock()
	_, _ = p.auditW.Write(append(b, '\n'))
	p.auditMu.Unlock()
}

func idString(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	return s
}

// OpenAuditLog opens an append-only JSONL audit file.
func OpenAuditLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}
