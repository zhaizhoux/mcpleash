package leash

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Policy defines deterministic firewall, filtering, and response-scrubbing rules.
type Policy struct {
	ReadOnly           bool
	AllowTools         []string
	DenyTools          []string
	BlockPathTraversal bool
	BlockShellInject   bool
	BlockSSRF          bool
	ScrubSecrets       bool
	MaxOutputBytes     int
}

// DefaultPolicy returns a secure default policy.
func DefaultPolicy() Policy {
	return Policy{
		BlockPathTraversal: true,
		BlockShellInject:   true,
		BlockSSRF:          true,
		ScrubSecrets:       true,
		MaxOutputBytes:     65536,
	}
}

var defaultReadOnlyDenyGlobs = []string{
	"*delete*", "*remove*", "*drop*", "*truncate*", "*destroy*", "*purge*",
	"*write*", "*create*", "*update*", "*patch*", "*put_*", "*post_*",
	"*exec*", "*shell*", "*bash*", "*run_command*", "*eval*",
	"*push*", "*merge*", "*kill*", "*alter*", "*insert*", "*chmod*", "*chown*",
}

var (
	reSQLWrite     = regexp.MustCompile(`(?i)\b(DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|GRANT\s+ALL)\b`)
	rePathTrav     = regexp.MustCompile(`(?:\.\./|\.\.\\|/etc/shadow|/etc/passwd|\.ssh/id_|/proc/self/environ)`)
	reShellInj     = regexp.MustCompile(`(?:\$\([^)]+\)|` + "`[^`]+`" + `|;\s*rm\s+-rf|\|\s*(?:sh|bash|zsh)\b|&&\s*(?:curl|wget)\b)`)
	reSSRFHost     = regexp.MustCompile(`(?i)\b(?:https?|ftp)://(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?::\d+)?|\bfile://`)
	reOpenAIKey    = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)
	reGitHubTok    = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	reAWSKey       = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	rePrivKeyBlock = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
)

// ToolAllowed checks whether a tool name passes allow/deny/read-only filtering.
func (p Policy) ToolAllowed(name string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, pat := range p.DenyTools {
		if globMatch(strings.ToLower(pat), lower) {
			return false, fmt.Sprintf("tool %q matched deny pattern %q", name, pat)
		}
	}
	if p.ReadOnly {
		for _, pat := range defaultReadOnlyDenyGlobs {
			if globMatch(pat, lower) {
				return false, fmt.Sprintf("tool %q blocked by --read-only policy (%s)", name, pat)
			}
		}
	}
	if len(p.AllowTools) > 0 {
		for _, pat := range p.AllowTools {
			if globMatch(strings.ToLower(pat), lower) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("tool %q not in --allow-tools allowlist", name)
	}
	return true, ""
}

// EvaluateCall checks both tool-name rules and argument safety guardrails.
func (p Policy) EvaluateCall(toolName string, args json.RawMessage) (allowed bool, reason string) {
	if ok, why := p.ToolAllowed(toolName); !ok {
		return false, why
	}
	flat := flattenJSONStrings(args)
	if p.ReadOnly && reSQLWrite.MatchString(flat) {
		return false, "SQL mutation statement blocked by --read-only policy"
	}
	if p.BlockPathTraversal && rePathTrav.MatchString(flat) {
		return false, "path traversal or sensitive host path blocked"
	}
	if p.BlockShellInject && reShellInj.MatchString(flat) {
		return false, "shell injection metacharacters blocked"
	}
	if p.BlockSSRF && reSSRFHost.MatchString(flat) {
		return false, "internal/metadata SSRF target blocked"
	}
	return true, ""
}

// ScrubAndTruncate redacts secrets and caps response string sizes safely at UTF-8 boundaries.
func (p Policy) ScrubAndTruncate(raw json.RawMessage) (out json.RawMessage, scrubbed bool, truncated bool) {
	var node any
	if err := json.Unmarshal(raw, &node); err != nil {
		return raw, false, false
	}

	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			s := x
			if p.ScrubSecrets {
				orig := s
				s = ScrubText(s)
				if s != orig {
					scrubbed = true
				}
			}
			if p.MaxOutputBytes > 0 && len(s) > p.MaxOutputBytes {
				s = truncateUTF8(s, p.MaxOutputBytes) + "\n[... truncated by mcpleash ...]"
				truncated = true
			}
			return s
		case []any:
			res := make([]any, len(x))
			for i := range x {
				res[i] = walk(x[i])
			}
			return res
		case map[string]any:
			res := make(map[string]any, len(x))
			for k, val := range x {
				res[k] = walk(val)
			}
			return res
		default:
			return v
		}
	}

	updated := walk(node)
	b, err := json.Marshal(updated)
	if err != nil {
		return raw, false, false
	}
	return b, scrubbed, truncated
}

// ScrubText redacts common credentials and tokens from text.
func ScrubText(s string) string {
	s = reOpenAIKey.ReplaceAllString(s, "[REDACTED_API_KEY]")
	s = reGitHubTok.ReplaceAllString(s, "[REDACTED_GH_TOKEN]")
	s = reAWSKey.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = rePrivKeyBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	return s
}

func flattenJSONStrings(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var node any
	if err := json.Unmarshal(raw, &node); err != nil {
		return string(raw)
	}
	var parts []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			parts = append(parts, x)
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		case map[string]any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(node)
	return strings.Join(parts, "\n")
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func globMatch(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	if err != nil {
		return strings.Contains(s, strings.Trim(pattern, "*"))
	}
	return ok
}
