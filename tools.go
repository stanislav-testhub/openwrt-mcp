package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const defaultCmdTimeout = 30 * time.Second

// cmdRunner executes argv directly -- never through a shell -- so there is no quoting or
// injection surface regardless of what the model puts in the arguments. It is a variable so
// tests can stand in a fake router: the tools are then exercised end to end on a workstation
// that has no ubus, uci, apk or wg, on any OS.
var cmdRunner = execRunner

func execRunner(ctx context.Context, stdin *string, argv []string) (string, string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(*stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// run executes argv with the given timeout and returns stdout, followed by stderr if any.
func run(ctx context.Context, timeout time.Duration, argv ...string) (string, error) {
	return runWith(ctx, timeout, nil, argv...)
}

// runStdin is run() with input piped in. It exists for key material (`wg pubkey`,
// `wg set ... preshared-key /dev/stdin`): passing a secret as an argv element would expose
// it in /proc to every process on the box for the lifetime of the call.
func runStdin(ctx context.Context, timeout time.Duration, stdin string, argv ...string) (string, error) {
	return runWith(ctx, timeout, &stdin, argv...)
}

func runWith(ctx context.Context, timeout time.Duration, stdin *string, argv ...string) (string, error) {
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, errOut, err := cmdRunner(ctx, stdin, argv)
	if e := strings.TrimSpace(errOut); e != "" {
		if out != "" {
			out += "\n"
		}
		out += e
	}
	if ctx.Err() == context.DeadlineExceeded {
		// The caller's own deadline can fire before this command's: say how long it really ran.
		if took := time.Since(started); took < timeout {
			timeout = took.Round(10 * time.Millisecond)
		}
		return out, withCode(codeTimeout, fmt.Errorf("timed out after %s", timeout))
	}
	return out, err
}

// runJSON runs argv and decodes its stdout as JSON into v.
func runJSON(ctx context.Context, v any, argv ...string) error {
	out, err := run(ctx, defaultCmdTimeout, argv...)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(out))
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		return fmt.Errorf("%s: unexpected output: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// sysRoot prefixes every file the tools read or write directly (leases, /proc, /sys,
// /etc/config, *.apk-new). "/" on the router; a fixture tree in tests.
var sysRoot = "/"

func sysPath(p string) string {
	if sysRoot == "/" {
		return p
	}
	return filepath.Join(sysRoot, filepath.FromSlash(p))
}

func readSys(p string) (string, error) {
	b, err := os.ReadFile(sysPath(p))
	return string(b), err
}

// maxResultBytes caps what any tool may return. A tool result lands in an agent's context
// window, so an unbounded one is a denial of service against the thing calling it. This is
// the backstop for output no structural pruning understands -- exec, logread, ubus replies
// that are one enormous object rather than long arrays.
const maxResultBytes = 64 << 10

func textResult(s string) *mcp.CallToolResult {
	if strings.TrimSpace(s) == "" {
		s = "(no output)"
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: capBytes(s, maxResultBytes)}}}
}

// errResultCoded is an error result that ends with its code line (errcode.go). Bounded like a
// result, since an error that carries a command's whole output can flood a context window just
// as well; the line is part of the bound, so nothing can cut it off.
func errResultCoded(s, line string) *mcp.CallToolResult {
	text := capBytes(s, maxResultBytes-len(line)-1) + "\n" + line
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

// maxArrayElems is how many elements of a long array survive pruning.
const maxArrayElems = 16

// pruner collapses long arrays in a decoded ubus reply, counting what it drops so the
// caller can tell "nothing to prune" from "pruned to nothing".
//
// The motivating case: per-client time series (hostapd airtime, luci-rpc host hints on a
// busy network) where a single reply runs to 100 KB of numbers that answer no question
// anyone asked. Pruning the decoded tree rather than truncating the string keeps the result
// parseable, which is the entire point.
type pruner struct {
	maxElems int
	dropped  int
}

func (p *pruner) walk(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = p.walk(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = p.walk(e)
		}
		if len(t) > p.maxElems {
			n := len(t) - p.maxElems
			p.dropped += n
			// Full slice expression: never write the marker into the caller's backing array.
			return append(t[:p.maxElems:p.maxElems], fmt.Sprintf("...+%d more", n))
		}
		return t
	}
	return v
}

// pruneMinBytes is the size below which a reply is returned whole, however long its arrays.
//
// Not every array is a time series. `ubus call iwinfo devices` on a many-SSID router returns
// a list of interface names in a couple of hundred bytes: capping that at 16 discards a real
// interface and, once the notice is added, makes the reply longer. Pruning has to earn its
// data loss, and on a reply small enough to read whole it never can.
const pruneMinBytes = 8 << 10

// pruneUbusJSON shortens long arrays in a ubus reply. Non-JSON output (ubus error text),
// small replies, and replies with nothing to prune are returned untouched, so the common
// case is byte-for-byte what ubus printed.
func pruneUbusJSON(out string) string {
	if len(out) < pruneMinBytes {
		return out
	}
	var v any
	if json.Unmarshal([]byte(out), &v) != nil {
		return out
	}
	p := &pruner{maxElems: maxArrayElems}
	pruned := p.walk(v)
	if p.dropped == 0 {
		return out
	}
	b, err := json.MarshalIndent(pruned, "", "\t")
	if err != nil {
		return out
	}
	res := fmt.Sprintf("%s\n\n%s", b, truncNotice(fmt.Sprintf("%d array element(s) dropped", p.dropped),
		fmt.Sprintf("arrays capped at %d, %d -> %d bytes; use a narrower ubus method for the full series",
			maxArrayElems, len(out), len(b))))
	// Belt and braces: re-indenting and the notice itself can outweigh what pruning saved.
	if len(res) >= len(out) {
		return out
	}
	return res
}

// mfaGate returns a refusal, or "" if the call may proceed. p is the policy that demands the
// factor (Config.mfaPolicy), nil when none does. Named rather than inlined in the
// tool wrapper so a test can drive it: a second factor that is never actually consulted is
// exactly the kind of control that looks present and protects nothing.
func (s *Server) mfaGate(p *Policy, client, tool string, now time.Time) string {
	if p == nil || !p.NeedsMFA(tool) {
		return ""
	}
	if _, open := s.mfa.UnlockedUntil(client, now); open {
		return ""
	}
	return fmt.Sprintf("denied: %s requires a second factor for %q\n"+
		"  call mfa_unlock with a current 6-digit code from your authenticator; "+
		"it stays unlocked for %s", tool, client, p.MFAWindow)
}

// maskOutput applies the redaction rule for one tool, with the config as it is now.
func (s *Server) maskOutput(tool string, in any, out string) string {
	c := s.cfg()
	return maskForTool(tool, in, out, c.RedactExtra, c.RedactOutput)
}

// presentOutput is the one path every tool result and error text takes to the caller:
// sanitise, then mask, then bound, then label. Sanitising comes first so that a control or
// zero-width character inside an option name cannot hide a secret line from the masker; the
// marker comes last so that nothing can cut it off.
func (s *Server) presentOutput(tool string, in any, text string) string {
	return labelUntrusted(tool, s.presentBody(tool, in, text))
}

// presentBody is presentOutput without the marker: sanitised, masked and bounded text. What a
// tool derives from its text for structuredContent (derivedStructured) is built from this, so
// the data can never show what the text hides.
func (s *Server) presentBody(tool string, in any, text string) string {
	text = sanitizeText(text)
	text = s.maskOutput(tool, in, text)
	if _, uncapped := uncappedTools[tool]; !uncapped {
		var cut int
		if text, cut = capLinesN(text, maxLineBytes); cut > 0 {
			text += "\n" + truncNotice(fmt.Sprintf("%d line(s) cut at %d bytes", cut, maxLineBytes),
				"narrow the request or filter the output")
		}
	}
	return text
}

// noteRedaction records, as a system event, that output redaction was switched on or off by
// the config file. Running unredacted is the operator's call, but it must leave a trace.
func (s *Server) noteRedaction(on bool, why string) {
	state := "ENABLED"
	if !on {
		state = "DISABLED"
	}
	s.audit.Record(AuditEvent{Time: nowISO(), Client: "<system>", Tool: "redact_output", Outcome: OutcomeOK,
		Summary: "tool output redaction " + state + ": " + why})
}

// mfaUnlock is the mfa_unlock handler, named and given the clock so a test can drive it. It
// applies the configured failed-attempt limit before every attempt: the config can change
// under a running daemon, and the store outlives each version of it.
func (s *Server) mfaUnlock(client, code string, now time.Time) (string, string, error) {
	cfg := s.cfg()
	s.mfa.SetLimit(cfg.MFAMaxFailures, cfg.MFALockout)
	window := defaultMFAWindow
	// Use the window from any policy that names this client, so a policy saying
	// 5m is not silently stretched to the default.
	for _, p := range cfg.Policies {
		if p.Client == client && p.Enabled && len(p.MFATools) > 0 {
			window = p.MFAWindow
			break
		}
	}
	until, err := s.mfa.Unlock(client, code, window, now)
	if err != nil {
		// Returned as an error so a wrong code audits as ERROR, distinct from a policy DENIED.
		// A lockout is a *LockoutError, which addTool records as DENIED: that one is a decision.
		return "", "mfa_unlock", err
	}
	return fmt.Sprintf("Unlocked until %s (%s).", until.Format(time.RFC3339), window), "mfa_unlock", nil
}

// ungatedTools need no policy. ubus_list is introspection only -- method names and argument
// types, never configuration data -- and without it an agent cannot discover what to ask
// for. mfa_unlock is how you satisfy the second factor, so gating it would be a deadlock;
// without a valid current code it does nothing but record a failed attempt.
var ungatedTools = map[string]bool{"ubus_list": true, "mfa_unlock": true, "request_access": true}

// addTool registers one tool behind the shared policy+audit gate.
//
// scopeOf derives the policy scope strings from the typed input; fn does the work and
// returns (output, summary, error). Neither can bypass the gate: authorisation happens
// in this wrapper, before fn is ever called.
// runTool calls a tool handler and turns a panic into an ordinary error, so one bad value fails
// that call (audited, masked, like any error) instead of ending the daemon every client shares.
func runTool[In any](ctx context.Context, name string, fn func(context.Context, In) (string, string, error), in In) (out, summary string, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("openwrt-mcp: %s panicked: %v\n%s", name, r, debug.Stack())
			out, summary, err = "", "", fmt.Errorf("internal error in %s: %v; the call failed, the daemon keeps running", name, r)
		}
	}()
	return fn(ctx, in)
}

// neverAllowed is every refusal no grant lifts: the session's profile, the deny floor, the shell gate
// and the argument rules. Such a call opens no approval request.
func (s *Server) neverAllowed(ctx context.Context, client, tool string, scopes []string, in any) string {
	if reason := profileFrom(ctx).refusal(tool, scopes); reason != "" {
		return reason
	}
	if reason := floorRefusal(in); reason != "" {
		return reason
	}
	cfg := s.cfg()
	if cfg.DenyShellExec {
		if reason := shellGateRefusal(in); reason != "" {
			return reason
		}
	}
	return ruleRefusal(ctx, cfg.Rules, client, in)
}

func addTool[In any](s *Server, srv *mcp.Server, client, name, desc string, ann *mcp.ToolAnnotations,
	scopeOf func(In) []string,
	fn func(context.Context, In) (string, string, error),
) {
	a := *ann // the presets are shared; the title and openWorldHint belong to this tool
	a.Title = toolTitle(name)
	a.OpenWorldHint = ptr(openWorldTools[name])
	schema := inputSchema[In]()
	srv.AddReceivingMiddleware(omitNulls(name, schema))
	s.parsers.Store(name, callParser(func(raw json.RawMessage) (any, []string, error) {
		var in In
		if err := decodeCall(raw, schema, &in); err != nil {
			return nil, nil, err
		}
		if v, ok := any(in).(interface{ validate() error }); ok {
			if err := v.validate(); err != nil {
				return nil, nil, err
			}
		}
		return in, scopeOf(in), nil
	}))
	mcp.AddTool(srv, &mcp.Tool{Name: name, Title: a.Title, Description: desc, Annotations: &a, InputSchema: schema, OutputSchema: outputSchemas[name]},
		func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
			started := time.Now()
			var structured any // set on a successful call that has structured content
			scopes := scopeOf(in)
			ev := AuditEvent{Time: nowISO(), Client: client, Tool: name, Scope: strings.Join(scopes, " ")}
			if b, err := json.Marshal(in); err == nil {
				var m any
				if json.Unmarshal(b, &m) == nil {
					ev.Args = m
				}
			}
			finish := func(res *mcp.CallToolResult, outcome Outcome, summary, errMsg string) (*mcp.CallToolResult, any, error) {
				ev.Outcome, ev.Summary, ev.Error = outcome, summary, errMsg
				ev.Duration = time.Since(started).Milliseconds()
				s.audit.Record(ev)
				return res, structured, nil
			}

			// A malformed call is a validation error, not a policy question: it must not reach the
			// gate, where it would be denied or open an approval request.
			if v, ok := any(in).(interface{ validate() error }); ok {
				if err := v.validate(); err != nil {
					return finish(errResultCoded(err.Error(), codeLine(errCode(err))), OutcomeError, "", err.Error())
				}
			}

			if reason := s.neverAllowed(ctx, client, name, scopes, in); reason != "" {
				return finish(errResultCoded(reason, codeLine(codePolicyDenied)), OutcomeDenied, "", reason)
			}
			var heldSlot func()
			var approvedNote string
			if !ungatedTools[name] {
				g := s.gate(ctx, req, client, name, scopes, in, ev.Args)
				if g.input != nil {
					return g.input, nil, nil // the question, not an outcome: the retry carries the answer
				}
				if g.p == nil {
					return finish(errResultCoded(g.denial, codeLine(g.code)), OutcomeDenied, "", g.denial)
				}
				p := g.p
				approvedNote, heldSlot = g.note, g.release
				if heldSlot != nil {
					defer heldSlot()
				}
				now := time.Now() // after any wait for approval
				if p.permitsAll() {
					ev.Via = permitAllAuditVia
				}
				// Second factor, checked after authorisation so an unauthorised caller
				// learns nothing about which tools are MFA-gated.
				if r := s.mfaGate(s.cfg().mfaPolicy(client, name, scopes, now), client, name, now); r != "" && !g.mfaDone {
					return finish(errResultCoded(r, codeLine(codeMFARequired)), OutcomeDenied, "", r)
				}
			}

			if !slotExempt[name] && heldSlot == nil {
				release, refusal := s.acquireSlot(ctx)
				if release == nil {
					return finish(errResultCoded(refusal, codeLine(codeTimeout)), OutcomeDenied, "", refusal)
				}
				defer release()
			}
			limit := deadlineFor(name)
			callCtx, cancel := context.WithTimeout(ctx, limit)
			defer cancel()

			stopProgress := startProgress(callCtx, req, name, in)
			callCtx, sink := withSink(callCtx)
			out, summary, err := runTool(callCtx, name, fn, in)
			stopProgress()
			if err != nil {
				switch {
				case errors.Is(callCtx.Err(), context.DeadlineExceeded):
					err = withCode(codeTimeout, fmt.Errorf("%s hit its %s limit: %w", name, limit, err))
				case errors.Is(ctx.Err(), context.Canceled):
					err = fmt.Errorf("cancelled by the client: %w", err)
				}
				msg := err.Error()
				if out != "" {
					msg += "\n" + out
				}
				// Staged changes are echoed in some error texts, and err.Error() is what the
				// audit log records: both are masked.
				msg = s.presentOutput(name, in, msg)
				errMsg := sanitizeText(s.maskOutput(name, in, err.Error()))
				outcome := OutcomeError
				var lock *LockoutError
				if errors.As(err, &lock) {
					outcome = OutcomeDenied // "we said no", not "it broke"
				}
				return finish(errResultCoded(msg, codeLine(errCode(err))), outcome, summary, errMsg)
			}
			structured = sink.value()
			body := s.presentBody(name, in, out)
			if derive := derivedStructured[name]; derive != nil && structured == nil {
				structured = derive(body)
			}
			text := labelUntrusted(name, body)
			if structured == nil && outputSchemas[name] != nil {
				// A free-text mode. Some clients show the model structuredContent alone, so the text goes there too.
				structured = map[string]any{"text": text}
			}
			res := textResult(text)
			if approvedNote != "" {
				res.Content = append(res.Content, &mcp.TextContent{Text: approvedNote})
			}
			return finish(res, OutcomeOK, summary, "")
		})
}

func clampSec(v, def, max int) time.Duration {
	if v <= 0 {
		v = def
	}
	if v > max {
		v = max
	}
	return time.Duration(v) * time.Second
}

func clampInt(v, def, lo, hi int) int {
	if v == 0 {
		v = def
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return v
}

// noScope is the scope function for tools whose policy check is tool-level only.
func noScope[In any](In) []string { return nil }

// unscopedTools are the tools registered with noScope: a call names nothing a limit could match,
// so a grant is on or off and a limited one would never apply. Keep it in step with registry.go.
var unscopedTools = map[string]bool{"ubus_list": true, "logread": true, "network_clients": true, "firewall_show": true,
	"uci_confirm": true, "uci_rollback": true, "pkg_query": true, "pkg_config_diff": true, "mfa_unlock": true, "request_access": true}

// Tool annotations: hints to the client, never a security boundary (the policy is). They let
// a client auto-approve reads and ask before writes.
var (
	annRead = &mcp.ToolAnnotations{ReadOnlyHint: true}
	annIdem = &mcp.ToolAnnotations{DestructiveHint: ptr(false), IdempotentHint: true}
	annDest = &mcp.ToolAnnotations{DestructiveHint: ptr(true)}
	// annDestIdem: removes something, and a repeat with the same arguments changes nothing more.
	annDestIdem = &mcp.ToolAnnotations{DestructiveHint: ptr(true), IdempotentHint: true}
	// annWrite: changes state (a file in /tmp, say) but cannot destroy anything, and is not
	// idempotent (each call makes a new file).
	annWrite = &mcp.ToolAnnotations{DestructiveHint: ptr(false)}
)

func ptr[T any](v T) *T { return &v }
