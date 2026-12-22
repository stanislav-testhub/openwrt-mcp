package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// We parse UCI ourselves rather than shelling to `uci show`. It is ~60 lines
// of trivial format, and doing it in-process makes the whole policy engine unit-testable
// on a workstation that has no uci binary. The `uci` binary is still used for *router*
// config via the tools -- just not for our own.

type uciSection struct {
	Type    string
	Name    string
	Options map[string]string
	Lists   map[string][]string
}

func parseUCI(r *bufio.Scanner) []uciSection {
	var out []uciSection
	var cur *uciSection
	for r.Scan() {
		fields, ok := splitUCI(r.Text())
		if !ok || len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "config":
			if cur != nil {
				out = append(out, *cur)
			}
			cur = &uciSection{Options: map[string]string{}, Lists: map[string][]string{}}
			if len(fields) > 1 {
				cur.Type = fields[1]
			}
			if len(fields) > 2 {
				cur.Name = fields[2]
			}
		case "option":
			if cur != nil && len(fields) > 2 {
				cur.Options[fields[1]] = fields[2]
			}
		case "list":
			if cur != nil && len(fields) > 2 && fields[2] != "" {
				cur.Lists[fields[1]] = append(cur.Lists[fields[1]], fields[2])
			}
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// splitUCI tokenises a UCI line, honouring single and double quotes and dropping # comments.
// A quoted empty string is a field of its own: `option socket ”` is how the stdio bridge is
// switched off, and dropping the empty value would leave the default in force.
func splitUCI(line string) ([]string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, false
	}
	var fields []string
	var buf strings.Builder
	var quote rune
	quoted := false // the current token was opened by a quote, so it exists even if empty
	flush := func() {
		if buf.Len() > 0 || quoted {
			fields = append(fields, buf.String())
			buf.Reset()
		}
		quoted = false
	}
	for _, c := range line {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				buf.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, quoted = c, true
		case c == ' ' || c == '\t':
			flush()
		case c == '#' && len(fields) >= 3:
			// trailing comment after a complete option line
			flush()
			return fields, true
		default:
			buf.WriteRune(c)
		}
	}
	flush()
	return fields, true
}

// ---------------------------------------------------------------- policies

type Policy struct {
	Client string
	Tools  []string
	Scopes []string // globs matched against a per-tool scope string
	// Calls are the hashes of the exact calls this policy covers (cards.go), CallTexts what each is, for
	// people. A policy with calls grants those and nothing by scope.
	Calls     []string
	CallTexts []string
	MaxPerMin int
	Expires   time.Time // zero == never expires
	Enabled   bool

	// MFATools names the granted tools that additionally require an unexpired TOTP unlock.
	// Empty == no second factor, which is the default and keeps older configs unchanged.
	MFATools  []string
	MFAWindow time.Duration

	// ApproveTools and ApproveScopes mark calls that a human must approve one at a time, whatever
	// grant covers them (callapproval.go, ROADMAP 6.1). Empty is the default and gates nothing.
	ApproveTools  []string
	ApproveScopes []string

	mu   sync.Mutex
	hits []time.Time // rolling 60s window; process-scoped by design (see README)
}

type Config struct {
	Listen     string // loopback TCP address of the HTTP transport; "" disables it
	Socket     string // unix socket for the stdio bridge; "" disables it
	AuditPath  string
	AuditMaxMB int
	// MemoryLimitMiB is Go's soft memory limit for the daemon; 0 leaves the runtime default (no limit).
	MemoryLimitMiB int
	// IdleExitMin stops the daemon after this many idle minutes (0: stays resident).
	IdleExitMin int
	Policies    []*Policy
	Rules       []*argRule // argument rules (rules.go); they only refuse
	// loadErr is set when the policy file changed under the running daemon and does not load: every
	// policy is then dropped (Server.cfg) and each gated call is refused with this reason.
	loadErr string
	// DenyShellExec refuses exec of every shell-equivalent program whatever the grant (shellequiv.go).
	DenyShellExec bool
	// ManagedPaths are the globs kind path of managed_file may touch; empty means the kind is off.
	ManagedPaths []string
	// Apps turns on the read-only MCP Apps views (apps.go) for clients that ask for them.
	Apps bool

	// Failed-attempt limiter for mfa_unlock (see MFAStore.Unlock).
	MFAMaxFailures int
	MFALockout     time.Duration

	// Output redaction (see redact_output.go). On unless the config says '0'; RedactExtra names
	// further options to treat as secret, lowercased.
	RedactOutput bool
	RedactExtra  []string

	// How many confirmed past versions of each UCI config are kept (see history.go); 0 is off.
	HistoryKeep int

	// Approval requests (requests.go): how long one stays open, and how long a refused call is
	// held for an answer. 0 waits for nothing, which is the behaviour before requests existed.
	RequestTTL  time.Duration
	RequestWait time.Duration

	// Optional channels (channels.go), each off until the owner switches it on.
	Pairing  bool
	PushHook bool

	// Approve in chat (chatapprove.go): on for the clients in ChatClients, or for every client
	// that negotiates elicitation when the list is empty.
	ChatApprove bool
	ChatClients []string

	// Profile names the defaults in force ("small"); Toolsets caps every client's catalogue
	// (option toolsets), nil for no cap.
	Profile  string
	Toolsets []string
}

const (
	defaultListen     = "127.0.0.1:8730"
	defaultSocket     = "/var/run/openwrt-mcp/mcp.sock"
	defaultAuditPath  = "/etc/openwrt-mcp/audit.jsonl"
	defaultAuditMaxMB = 16
)

// parseLockout reads mfa_lockout: bare seconds ('300') or a duration ('5m'). Junk or a value
// that is not positive is reported as !ok, so the caller keeps the default.
func parseLockout(s string) (time.Duration, bool) {
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * time.Second, n > 0
	}
	d, err := parseDuration(s)
	return d, err == nil && d > 0
}

func LoadConfig(configPath string) (*Config, error) {
	c := &Config{Listen: defaultListen, Socket: defaultSocket, AuditPath: defaultAuditPath, AuditMaxMB: defaultAuditMaxMB,
		MFAMaxFailures: defaultMFAMaxFailures, MFALockout: defaultMFALockout, RedactOutput: true,
		HistoryKeep: defaultHistoryKeep, RequestTTL: defaultRequestTTL, RequestWait: defaultRequestWait}
	f, err := os.Open(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil // no config == no policies == deny everything gated. Valid state.
		}
		return nil, err
	}
	defer f.Close()

	for _, s := range parseUCI(bufio.NewScanner(f)) {
		switch s.Type {
		case "server":
			c.Profile = applyProfile(s.Options)
			if v, ok := s.Options["listen"]; ok {
				c.Listen = v // '' turns the loopback HTTP listener off
			}
			// A path under the web root or a CGI directory keeps the default, like any other
			// nonsense value: publishing the audit log or a root-owned socket is never wanted.
			if v, ok := s.Options["socket"]; ok {
				if err := checkNotWebServed(v); err != nil {
					log.Printf("openwrt-mcp: ignoring option socket: %v", err)
				} else {
					c.Socket = v // '' turns the stdio bridge off
				}
			}
			if v := s.Options["audit"]; v != "" {
				if err := checkNotWebServed(v); err != nil {
					log.Printf("openwrt-mcp: ignoring option audit: %v", err)
				} else {
					c.AuditPath = v
				}
			}
			if v, err := strconv.Atoi(s.Options["audit_max_mb"]); err == nil && v > 0 {
				c.AuditMaxMB = v
			} else if _, set := s.Options["audit_max_mb"]; !set {
				c.AuditMaxMB = defaultAuditMB(c.AuditPath)
			}
			if ts, err := parseToolsetCap(s.Options["toolsets"]); err != nil {
				log.Printf("openwrt-mcp: ignoring option toolsets %q: unknown toolset (known: %s)", s.Options["toolsets"], strings.Join(toolsetNames, ", "))
			} else {
				c.Toolsets = ts
			}
			if v, err := strconv.Atoi(s.Options["memory_limit"]); err == nil && v > 0 {
				c.MemoryLimitMiB = clampInt(v, v, minMemoryLimitMiB, maxMemoryLimitMiB)
			}
			if v, err := strconv.Atoi(s.Options["idle_exit"]); err == nil && v > 0 {
				c.IdleExitMin = min(v, maxIdleExitMin)
			}
			if v, err := strconv.Atoi(s.Options["mfa_max_failures"]); err == nil && v > 0 {
				c.MFAMaxFailures = min(v, maxMFAMaxFailures)
			}
			if d, ok := parseLockout(s.Options["mfa_lockout"]); ok {
				c.MFALockout = min(d, maxMFALockout)
			}
			// 0 is a real setting here (history off), so only junk and negatives keep the default.
			if v, err := strconv.Atoi(s.Options["history_keep"]); err == nil && v >= 0 {
				c.HistoryKeep = min(v, maxHistoryKeep)
			}
			if d, ok := parseLockout(s.Options["request_ttl"]); ok {
				c.RequestTTL = min(max(d, minRequestTTL), maxRequestTTL)
			}
			if v, err := strconv.Atoi(s.Options["request_wait"]); err == nil && v >= 0 {
				c.RequestWait = min(time.Duration(v)*time.Second, maxRequestWait)
			}
			c.DenyShellExec = s.Options["deny_shell_exec"] == "1"
			c.Apps = s.Options["apps"] == "1"
			for _, g := range s.Lists["managed_path"] {
				if _, err := canonManagedPath(strings.ReplaceAll(strings.ReplaceAll(g, "*", "x"), "?", "x")); err != nil || !strings.HasPrefix(g, "/") {
					log.Printf("openwrt-mcp: ignoring managed_path %q: want an absolute, clean glob outside the deny floor", g)
					continue
				}
				c.ManagedPaths = append(c.ManagedPaths, g)
			}
			c.Pairing = s.Options["pairing"] == "1"
			c.PushHook = s.Options["push_hook"] == "1"
			c.ChatApprove = s.Options["chat_approve"] == "1"
			c.ChatClients = s.Lists["chat_approve_client"]
			// Only a literal 0 turns redaction off: a typo must not.
			if v, ok := s.Options["redact_output"]; ok {
				c.RedactOutput = v != "0"
			}
			names := append(strings.Fields(s.Options["redact_extra"]), s.Lists["redact_extra"]...)
			for _, n := range names {
				c.RedactExtra = append(c.RedactExtra, strings.ToLower(strings.TrimSpace(n)))
			}
		case "rule":
			r, err := ruleFromSection(s)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", s.Name, err)
			}
			c.Rules = append(c.Rules, r)
		case "policy":
			p, err := policyFromSection(s)
			if err != nil {
				return nil, fmt.Errorf("policy %q: %w", s.Name, err)
			}
			c.Policies = append(c.Policies, p)
		}
	}
	return c, nil
}

func policyFromSection(s uciSection) (*Policy, error) {
	p := &Policy{
		Client:    s.Options["client"],
		Tools:     s.Lists["tools"],
		Scopes:    s.Lists["scopes"],
		MaxPerMin: 60,
		Enabled:   s.Options["enabled"] != "0",
	}
	if p.Client == "" {
		return nil, fmt.Errorf("missing 'client'")
	}
	// `option tools 'a b c'` is accepted alongside `list tools 'a'` for terser hand-editing.
	if v := s.Options["tools"]; v != "" {
		p.Tools = append(p.Tools, strings.Fields(v)...)
	}
	if v := s.Options["scopes"]; v != "" {
		p.Scopes = append(p.Scopes, strings.Fields(v)...)
	}
	if len(p.Tools) == 0 {
		return nil, fmt.Errorf("grants no tools")
	}
	var err error
	if p.Calls, p.CallTexts, err = parseCallLines(s.Lists["calls"]); err != nil {
		return nil, err
	}
	if len(p.Calls) > 0 && len(p.Scopes) > 0 {
		return nil, fmt.Errorf("has both 'calls' and 'scopes': a policy holds one or the other")
	}
	if v, err := strconv.Atoi(s.Options["max_per_min"]); err == nil && v > 0 {
		p.MaxPerMin = v
	}
	if v := s.Options["expires"]; v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			if t, err = time.Parse("2006-01-02", v); err != nil {
				return nil, fmt.Errorf("bad 'expires' %q: want RFC3339 or YYYY-MM-DD", v)
			}
		}
		p.Expires = t
	}

	// Optional second factor. Absent means off, so every existing config keeps working
	// exactly as before -- this can only ever take permission away, never add it.
	p.MFATools = s.Lists["mfa_tools"]
	if v := s.Options["mfa_tools"]; v != "" {
		p.MFATools = append(p.MFATools, strings.Fields(v)...)
	}
	for _, t := range p.MFATools {
		if !contains(p.Tools, t) && t != "*" {
			return nil, fmt.Errorf("mfa_tools names %q, which this policy does not grant", t)
		}
	}
	p.ApproveTools = append(s.Lists["approve_tools"], strings.Fields(s.Options["approve_tools"])...)
	for _, t := range p.ApproveTools {
		if !contains(p.Tools, t) && t != "*" {
			return nil, fmt.Errorf("approve_tools names %q, which this policy does not grant", t)
		}
	}
	p.ApproveScopes = append(s.Lists["approve_scopes"], strings.Fields(s.Options["approve_scopes"])...)
	w, err := parseMFAWindow(s.Options["mfa_window"])
	if err != nil {
		return nil, fmt.Errorf("bad 'mfa_window': %w", err)
	}
	p.MFAWindow = w
	return p, nil
}

// NeedsMFA reports whether this policy requires a second factor for the named tool.
// "*" in mfa_tools covers every tool the policy grants.
func (p *Policy) NeedsMFA(tool string) bool {
	for _, t := range p.MFATools {
		if t == "*" || t == tool {
			return true
		}
	}
	return false
}

// Authorise reports whether any single policy permits client/tool and covers *every*
// scope in scopes. Denial is the default: a miss on any dimension falls through to the
// next policy and, if none match, to a refusal. A policy can only ever *add* permission,
// never widen another policy's -- which is why all scopes must be satisfied by one policy
// rather than collected across several.
//
// One rate token is consumed per authorised call, not per scope.
func (c *Config) Authorise(client, tool string, scopes []string, now time.Time) (bool, string) {
	p, reason := c.AuthorisePolicy(client, tool, scopes, now)
	return p != nil, reason
}

// AuthorisePolicy is Authorise plus the policy that granted the call, which the caller needs
// to know whether that grant additionally demands a second factor. Authorise remains as the
// boolean form because most callers only ask "may I".
func (c *Config) AuthorisePolicy(client, tool string, scopes []string, now time.Time) (*Policy, string) {
	p, reason, _ := c.authorise(client, tool, scopes, now)
	return p, reason
}

// authorise is AuthorisePolicy plus the scope the check failed on, which a request records. It
// is empty for a grant and for a rate limit, the one refusal that more access would not cure.
func (c *Config) authorise(client, tool string, scopes []string, now time.Time) (*Policy, string, string) {
	if c.loadErr != "" {
		return nil, "denied: the policy file does not load, so nothing is granted until it is fixed: " + c.loadErr, ""
	}
	var sawClientTool bool
	var uncovered string
	var live [][]string
	var livePol []*Policy
	for _, p := range c.Policies {
		if !p.Enabled || p.Client != client || !contains(p.Tools, tool) || len(p.Calls) > 0 { // calls: authoriseCall
			continue
		}
		if !p.Expires.IsZero() && now.After(p.Expires) {
			continue
		}
		sawClientTool = true
		live = append(live, p.Scopes)
		livePol = append(livePol, p)
		if miss, ok := firstUncovered(tool, p.Scopes, scopes); !ok {
			uncovered = miss
			continue
		}
		if !p.takeToken(now) {
			return nil, fmt.Sprintf("rate limit: policy for %q allows %d calls/min to %s", client, p.MaxPerMin, tool), ""
		}
		return p, "", ""
	}
	if sawClientTool && uncovered != "" {
		// Every scope no policy covers, not just the first: the request then asks for all of them
		// at once, and one approval lets the call through instead of one round per scope.
		var missing []string
		for _, sc := range scopes {
			covered := false
			for _, globs := range live {
				covered = covered || toolScopeCovered(tool, globs, sc)
			}
			if !covered {
				missing = append(missing, sc)
			}
		}
		if len(missing) == 0 {
			// Grants add up: every scope is covered by some policy, though none covers them all (a
			// section from one approval, its options from another). Charge the first policy that
			// covers anything.
			for _, p := range livePol {
				if coversAny(tool, p.Scopes, scopes) {
					if !p.takeToken(now) {
						return nil, fmt.Sprintf("rate limit: policy for %q allows %d calls/min to %s", client, p.MaxPerMin, tool), ""
					}
					return p, "", ""
				}
			}
			missing = []string{uncovered}
		}
		all := strings.Join(missing, " ")
		what := fmt.Sprintf("%q", missing[0])
		if len(missing) > 1 {
			what = fmt.Sprintf("%d of its scopes, first %q", len(missing), missing[0])
		}
		flag, note := rootCodeNote(tool, missing)
		return nil, fmt.Sprintf("denied: %s is granted to %q but no policy scope covers %s\n"+
			"  grant it: openwrt-mcp allow %s %s '%s' 60m%s%s", tool, client, what, client, tool, all, flag, note), all
	}
	all := orStar(strings.Join(scopes, " "))
	flag, note := rootCodeNote(tool, scopes)
	return nil, fmt.Sprintf("denied: no policy grants %s to %q\n"+
		"  grant it: openwrt-mcp allow %s %s '%s' 60m%s%s", tool, client, client, tool, all, flag, note), all
}

// rootCodeNote explains a denial of a uci_apply scope that names a program root runs: a broad
// grant does not cover it, and the grant that does is a root shell.
func rootCodeNote(tool string, scopes []string) (flag, note string) {
	if tool != "uci_apply" {
		return "", ""
	}
	for _, sc := range scopes {
		if _, ok := uciRootCodeOption(sc); ok {
			return " --shell-equivalent", fmt.Sprintf("\n  %s names a program root runs: only a grant that names the option covers it, "+
				"and that grant is a root shell", sc)
		}
	}
	return "", ""
}

// coversAny reports whether the globs cover at least one of the scopes of tool.
func coversAny(tool string, globs, scopes []string) bool {
	for _, s := range scopes {
		if toolScopeCovered(tool, globs, s) {
			return true
		}
	}
	return false
}

// firstUncovered returns the first scope of tool not covered by any glob. ok is true only when
// every scope is covered (vacuously true for an empty scope list).
func firstUncovered(tool string, globs, scopes []string) (string, bool) {
	for _, s := range scopes {
		if !toolScopeCovered(tool, globs, s) {
			return s, false
		}
	}
	return "", true
}

func (p *Policy) takeToken(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	cut := now.Add(-time.Minute)
	kept := p.hits[:0]
	for _, h := range p.hits {
		if h.After(cut) {
			kept = append(kept, h)
		}
	}
	p.hits = kept
	if len(p.hits) >= p.MaxPerMin {
		return false
	}
	p.hits = append(p.hits, now)
	return true
}

// literalBrackets makes '[' and ']' match themselves. Scopes name anonymous UCI sections as
// "firewall.@rule[3]", and path.Match would read "[3]" as a character class -- so a grant
// written exactly as the scope it should cover ("system.@system[0].hostname") silently
// failed to match it. Only '*' and '?' are wildcards.
var literalBrackets = strings.NewReplacer("[", `\[`, "]", `\]`)

func matchAny(globs []string, s string) bool {
	for _, g := range globs {
		if g == "*" || g == s {
			return true
		}
		if ok, err := path.Match(literalBrackets.Replace(g), s); err == nil && ok {
			return true
		}
	}
	return false
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

// ---------------------------------------------------------------- tokens

// Tokens are stored hash-only: the raw bearer is shown once at pair time and never
// recoverable. File format is "<sha256hex> <client name>" per line, mode 0600.
type TokenStore struct {
	path   string
	mu     sync.RWMutex
	byHash map[string]string
	stamp  fileStamp
}

func LoadTokens(p string) (*TokenStore, error) {
	ts := &TokenStore{path: p, byHash: map[string]string{}}
	return ts, ts.reload()
}

func (ts *TokenStore) reload() error {
	st, err := os.Stat(ts.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	f, err := os.Open(ts.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fresh := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), " ", 2)
		if len(parts) == 2 && parts[0] != "" {
			fresh[parts[0]] = parts[1]
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	ts.mu.Lock()
	ts.byHash, ts.stamp = fresh, fileStamp{st}
	ts.mu.Unlock()
	return nil
}

// reloadIfChanged picks up `pair` and `unpair` run from the CLI while the daemon is
// live. Without it a revoked token would stay valid until the next restart -- the
// dangerous direction of a stale cache, and a bug Haven shipped once already.
func (ts *TokenStore) reloadIfChanged() {
	st, err := os.Stat(ts.path)
	if os.IsNotExist(err) {
		// A deleted token file pairs nobody, as at startup: its tokens stop resolving now.
		ts.mu.Lock()
		ts.byHash, ts.stamp = map[string]string{}, fileStamp{}
		ts.mu.Unlock()
		return
	}
	if err != nil {
		return
	}
	ts.mu.RLock()
	same := fileStamp{st}.same(ts.stamp)
	ts.mu.RUnlock()
	if !same {
		_ = ts.reload()
	}
}

// Resolve maps a raw bearer token to a client name in constant time with respect to
// the stored digests, so it cannot be used as a timing oracle.
func (ts *TokenStore) Resolve(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	ts.reloadIfChanged()
	sum := sha256.Sum256([]byte(raw))
	want := []byte(hex.EncodeToString(sum[:]))
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	var name string
	var found int
	for h, n := range ts.byHash {
		if subtle.ConstantTimeCompare([]byte(h), want) == 1 {
			name, found = n, 1
		}
	}
	return name, found == 1
}

func (ts *TokenStore) Mint(client string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	raw := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	ts.mu.Lock()
	ts.byHash[hex.EncodeToString(sum[:])] = client
	ts.mu.Unlock()
	return raw, ts.save()
}

func (ts *TokenStore) Revoke(client string) int {
	ts.mu.Lock()
	n := 0
	for h, c := range ts.byHash {
		if c == client {
			delete(ts.byHash, h)
			n++
		}
	}
	ts.mu.Unlock()
	if n > 0 {
		_ = ts.save()
	}
	return n
}

func (ts *TokenStore) Clients() []string {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	for _, c := range ts.byHash {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func (ts *TokenStore) save() error {
	if err := os.MkdirAll(path.Dir(ts.path), 0o700); err != nil {
		return err
	}
	var b strings.Builder
	ts.mu.RLock()
	for h, c := range ts.byHash {
		fmt.Fprintf(&b, "%s %s\n", h, c)
	}
	ts.mu.RUnlock()
	tmp := tokensTmpPath(ts.path)
	if err := writeSynced(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ts.path)
}

// Bounds of option memory_limit (MiB). Below the floor the collector runs back to back and starves the
// daemon; above the ceiling the setting means nothing on a router.
const (
	minMemoryLimitMiB = 8
	maxMemoryLimitMiB = 4096
)

// applyMemoryLimit sets the runtime's soft limit (ROADMAP 10.3); 0 keeps today's behaviour.
func applyMemoryLimit(mib int) {
	if mib > 0 {
		debug.SetMemoryLimit(int64(mib) << 20)
	}
}
