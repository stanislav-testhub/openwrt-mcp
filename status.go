package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

// `openwrt-mcp status --json` backs the LuCI page (Services -> MCP Server).
//
// Deliberately a CLI subcommand rather than an HTTP endpoint. The daemon's only listener is
// loopback and unauthenticated reachability is explicitly not treated as identity, so adding
// a second HTTP surface would mean either leaving policy and audit data readable to every
// process on the router, or storing a bearer token on the router for the UI to present --
// the same hole the README rejects for rpcd's credentialed uci apply.
//
// A CLI read has neither problem: LuCI reaches it through rpcd's file.exec, which runs as
// root and is granted exactly this command line by the page's ACL, so it exposes nothing
// that caller could not already reach.
// It also keeps every administrative operation on one surface.

type statusReport struct {
	Version  string         `json:"version"`
	Source   string         `json:"source"`
	Listen   string         `json:"listen"`
	IdleExit int            `json:"idle_exit_min,omitempty"` // minutes; the daemon stops itself when unused
	Socket   string         `json:"socket"`
	Running  bool           `json:"running"`
	Pending  []pendingRow   `json:"pending"`
	Clients  []clientReport `json:"clients"`
	Policies []policyReport `json:"policies"`
	Audit    []auditRow     `json:"audit"`
	Counts   map[string]int `json:"counts"`

	PermitAll []permitAllRow `json:"permit_all"`

	LastDisconnect *disconnectRow `json:"last_disconnect,omitempty"`
}

// pendingRow is an apply awaiting uci_confirm, read from the daemon's on-flash record.
type pendingRow struct {
	Token    string   `json:"token"`
	Client   string   `json:"client"`
	Configs  []string `json:"configs"`
	Deadline string   `json:"deadline"`
}

type clientReport struct {
	Name string `json:"name"`
	// No token and no digest. Tokens are unrecoverable by construction and digests are
	// credential material; neither belongs in a browser.
	Policies int `json:"policies"`
}

type policyReport struct {
	// Index is the block's position among this client's grants in file order: what the LuCI
	// revoke names.
	Index     int      `json:"index"`
	Client    string   `json:"client"`
	Tools     []string `json:"tools"`
	Scopes    []string `json:"scopes"`
	Calls     []string `json:"calls,omitempty"` // the exact root calls it covers, instead of scopes
	MaxPerMin int      `json:"max_per_min"`
	Expires   string   `json:"expires,omitempty"`
	Expired   bool     `json:"expired"`
	Enabled   bool     `json:"enabled"`

	// ShellEquivalent names what the grant lets the client run that is as good as a root shell.
	ShellEquivalent []string `json:"shell_equivalent,omitempty"`

	// ApproveTools and ApproveScopes are what of this grant still waits for a yes on each call (6.1).
	ApproveTools  []string `json:"approve_tools,omitempty"`
	ApproveScopes []string `json:"approve_scopes,omitempty"`
}

type auditRow struct {
	Time    string `json:"time"`
	Client  string `json:"client"`
	Tool    string `json:"tool,omitempty"`
	Scope   string `json:"scope,omitempty"`
	Outcome string `json:"outcome"`
	Summary string `json:"summary,omitempty"`
	Error   string `json:"error,omitempty"`
}

// all lists expired grants in the text output; without it they are one count line. JSON always
// carries every grant, with its expired flag.
func runStatus(configPath, statePath string, auditLines int, asJSON, all bool) error {
	rep, err := buildStatus(configPath, statePath, auditLines)
	if err != nil {
		return err
	}
	if !asJSON {
		return writeStatusText(os.Stdout, rep, all)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// grantLimits is what a grant covers, for the text reports: its scopes, or the exact calls.
func grantLimits(scopes, calls []string) string {
	if len(calls) > 0 {
		return "exactly: " + strings.Join(calls, "; ")
	}
	return strings.Join(scopes, " ")
}

// policyReports lists the grants in file order. perClient receives how many each client has.
func policyReports(cfg *Config, now time.Time, perClient map[string]int) []policyReport {
	var out []policyReport
	for _, p := range cfg.Policies {
		pr := policyReport{
			Index:  perClient[p.Client],
			Client: p.Client, Tools: p.Tools, Scopes: p.Scopes, Calls: p.CallTexts,
			MaxPerMin: p.MaxPerMin, Enabled: p.Enabled, ShellEquivalent: p.shellEquivalent(),
			ApproveTools: p.ApproveTools, ApproveScopes: p.ApproveScopes,
		}
		if !p.Expires.IsZero() {
			pr.Expires = p.Expires.Format(time.RFC3339)
			pr.Expired = now.After(p.Expires)
		}
		out = append(out, pr)
		perClient[p.Client]++
	}
	return out
}

func buildStatus(configPath, statePath string, auditLines int) (statusReport, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return statusReport{}, err
	}

	rep := statusReport{
		Version:  version,
		Source:   sourceURL,
		Listen:   cfg.Listen,
		IdleExit: cfg.IdleExitMin,
		Socket:   cfg.Socket,
		Running:  daemonUp(cfg),
		Counts:   map[string]int{},
	}

	perClient := map[string]int{}
	rep.PermitAll = activePermitAll(cfg, time.Now())
	rep.Policies = policyReports(cfg, time.Now(), perClient)

	// Pairings come from the token store, not from the policy list: a client can be paired
	// with nothing granted, and that is worth seeing rather than hiding.
	if ts, err := LoadTokens(tokensPath(statePath)); err == nil {
		names := ts.Clients()
		sort.Strings(names)
		for _, n := range names {
			rep.Clients = append(rep.Clients, clientReport{Name: n, Policies: perClient[n]})
		}
	}

	if b, err := os.ReadFile(pendingPath(statePath)); err == nil {
		var list []pendingApply
		if json.Unmarshal(b, &list) == nil {
			for _, p := range list {
				rep.Pending = append(rep.Pending, pendingRow{Token: p.Token, Client: p.Client,
					Configs: p.Configs, Deadline: p.Deadline.Format(time.RFC3339)})
			}
		}
	}
	rep.Audit = tailAudit(cfg.AuditPath, auditLines)
	if d := lastDisconnect(cfg.AuditPath); d != nil {
		rep.LastDisconnect = &disconnectRow{Time: d.Time, Client: sanitizeText(d.Client), Reason: sanitizeText(d.Reason)}
	}
	rep.Counts["clients"] = len(rep.Clients)
	rep.Counts["policies"] = len(rep.Policies)
	rep.Counts["audit_shown"] = len(rep.Audit)
	return rep, nil
}

// daemonRunning checks that *this daemon* is serving on the configured address, not merely
// that the port is occupied. A bare TCP dial is a proxy for the wrong question: 8730 is a
// perfectly ordinary port for something else to hold -- an ssh -L on a workstation will
// answer it happily -- and reporting that as "running" would be a lie in exactly the case a
// status pane exists to catch. So ask /health and require it to identify itself.
// daemonUp asks the HTTP listener, or the bridge socket when HTTP is off.
func daemonUp(cfg *Config) bool {
	if cfg.Listen != "" {
		return daemonRunning(cfg.Listen)
	}
	c, err := net.DialTimeout("unix", cfg.Socket, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func daemonRunning(listen string) bool {
	if listen == "" {
		listen = defaultListen
	}
	c, err := net.DialTimeout("tcp", listen, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(c, "GET /health HTTP/1.0\r\nHost: %s\r\n\r\n", listen); err != nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(c, 4096))
	return strings.Contains(string(body), "openwrt-mcp")
}

// tailAudit returns the last n entries of the JSONL audit log, oldest first.
//
// The auditor has already redacted secret-looking values on the way in, so nothing further is
// stripped here -- doing it twice invites the two implementations to disagree about what
// counts as a secret. Args are dropped entirely: they are the bulkiest field and the least
// useful in a status pane.
func tailAudit(path string, n int) []auditRow {
	if n <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	// A ring buffer keeps this O(n) in memory no matter how large the log has grown.
	ring := make([]string, n)
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ring[count%n] = line
		count++
	}

	start, total := 0, count
	if total > n {
		start, total = count%n, n
	}
	out := make([]auditRow, 0, total)
	for i := 0; i < total; i++ {
		var e AuditEvent
		if json.Unmarshal([]byte(ring[(start+i)%n]), &e) != nil {
			continue
		}
		out = append(out, auditRow{
			Time: e.Time, Client: sanitizeText(e.Client), Tool: sanitizeText(e.Tool), Scope: sanitizeText(e.Scope),
			Outcome: sanitizeText(string(e.Outcome)), Summary: sanitizeText(e.Summary), Error: sanitizeText(firstLine(e.Error)),
		})
	}
	return out
}

// firstLine keeps a refusal's headline and drops the "grant it: ..." remedy that follows,
// which is actionable at a terminal and just noise in a table.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// daemonState is how status and the diagnostic bundle word whether the daemon is up.
func daemonState(running bool, idleExitMin int) string {
	switch {
	case running:
		return "running"
	case idleExitMin > 0:
		return "stopped (starts on demand)"
	}
	return "stopped"
}

func writeStatusText(w io.Writer, r statusReport, all bool) error {
	state := daemonState(r.Running, r.IdleExit)
	fmt.Fprintf(w, "openwrt-mcp %s -- %s on %s\n", r.Version, state, orDefault(r.Listen, "the socket only (HTTP off)"))
	fmt.Fprintf(w, "%d paired client(s), %d policy/policies\n", len(r.Clients), len(r.Policies))
	for _, c := range r.Clients {
		fmt.Fprintf(w, "  %s (%d policy/policies)\n", c.Name, c.Policies)
	}
	if d := r.LastDisconnect; d != nil {
		fmt.Fprintf(w, "last disconnect: %s %s: %s\n", d.Time, d.Client, d.Reason)
	}
	hidden := 0
	for _, p := range r.Policies {
		if p.Expired && !all {
			hidden++
			continue
		}
		exp := "never"
		if p.Expires != "" {
			exp = p.Expires
			if p.Expired {
				exp += " (EXPIRED)"
			}
		}
		fmt.Fprintf(w, "  %s: %s on %s, %d/min, expires %s\n",
			p.Client, strings.Join(p.Tools, ","), grantLimits(p.Scopes, p.Calls), p.MaxPerMin, exp)
		if len(p.ShellEquivalent) > 0 {
			fmt.Fprintf(w, "    shell-equivalent: %s (a root shell)\n", describeShellEquivalent(p.ShellEquivalent))
		}
		if len(p.ApproveTools)+len(p.ApproveScopes) > 0 {
			fmt.Fprintf(w, "    approve: tools %s; scopes %s (each call waits for a yes)\n", orDash(p.ApproveTools), orDash(p.ApproveScopes))
		}
	}
	if hidden > 0 {
		fmt.Fprintf(w, "  %d expired grant(s) not shown: `openwrt-mcp status --all` lists them, `openwrt-mcp prune` deletes them\n", hidden)
	}
	for _, a := range r.Audit {
		fmt.Fprintf(w, "  %s %-7s %-12s %s\n", a.Time, a.Outcome, a.Tool, a.Scope)
	}
	return nil
}
