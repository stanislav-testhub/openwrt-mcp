package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Per-call approval (ROADMAP 6.1, docs/per-call-approval.md): a call that a grant already covers is
// held for one human's yes, bound to the exact arguments, used once.

// needsApproval reports whether any live policy of the client marks this call `approve`: its tool
// in approve_tools ("*" for all), or one of its scopes matching an approve_scopes glob. It looks at
// every policy of the client, not only the one that grants the call, because approval is a
// restriction: a timed grant from a chat answer, or a second policy, must not lift it.
func (c *Config) needsApproval(client, tool string, scopes []string, now time.Time) bool {
	for _, p := range c.Policies {
		if !p.Enabled || p.Client != client || (!p.Expires.IsZero() && now.After(p.Expires)) {
			continue
		}
		if contains(p.ApproveTools, tool) || contains(p.ApproveTools, "*") || coversAny("", p.ApproveScopes, scopes) {
			return true
		}
	}
	return false
}

// mfaPolicy returns a live policy of the client that grants the tool, covers one of the call's scopes
// and lists the tool in mfa_tools, or nil when none does. Like needsApproval it looks at every policy,
// not only the one charged for the call: a second factor is a restriction, so neither policy order
// nor an extra scope that a plain policy covers can lift it (audit 6.7).
func (c *Config) mfaPolicy(client, tool string, scopes []string, now time.Time) *Policy {
	for _, p := range c.Policies {
		if !p.Enabled || p.Client != client || !contains(p.Tools, tool) || (!p.Expires.IsZero() && now.After(p.Expires)) {
			continue
		}
		if p.NeedsMFA(tool) && (len(scopes) == 0 || coversAny("", p.Scopes, scopes)) {
			return p
		}
	}
	return nil
}

// mfaForTool reports whether any live policy of the client lists the tool (or "*") in mfa_tools,
// whatever its scopes: the owner wants a code for that tool from that client.
func (c *Config) mfaForTool(client, tool string, now time.Time) bool {
	for _, p := range c.Policies {
		if p.Enabled && p.Client == client && (p.Expires.IsZero() || !now.After(p.Expires)) && p.NeedsMFA(tool) {
			return true
		}
	}
	return false
}

// bindHash identifies the exact arguments of a call. It is taken over the raw input, not the
// redacted text the card shows, so two calls that differ only in a masked value are two calls.
func bindHash(in any) string {
	b, err := json.Marshal(in) // struct fields in order, map keys sorted: the same call, the same bytes
	if err != nil {
		return "unbindable" // never equal to a hash: the approval cannot be matched, so the call stays held
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// callInputKey names the chat prompt for one call. It differs from chatInputKey (the prompt for a
// grant) because a call can need both in turn, and a retry carries the earlier answer along.
const callInputKey = "approve_call"

// callPrompt asks the client to approve one call, once. It names the request and the redacted
// arguments the card holds, never the raw ones. There is no duration: nothing is granted. Behind a
// second factor it also asks for the current code, which reaches the daemon from the person and not
// through the model.
func callPrompt(r Request, withCode bool) *mcp.CallToolResult {
	// Only the head is cleaned and bounded: the arguments are the card text, already escaped and
	// within the cap, and cutting them here could hide the tail the approval covers.
	head := truncate(sanitizeText(fmt.Sprintf("Run %s on %s for %s, once? Request %s on the router.",
		r.Tool, orStar(r.Scope), r.Client, r.ID)), 300)
	props := map[string]any{}
	if withCode {
		props["code"] = map[string]any{"type": "string", "title": "Authenticator code", "minLength": 6, "maxLength": 6}
	}
	schema := map[string]any{"type": "object", "properties": props}
	if withCode {
		schema["required"] = []string{"code"}
	}
	return &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{callInputKey: &mcp.ElicitParams{
		Message: head + " Arguments: " + r.Args, RequestedSchema: schema}}}
}

// callApproval is the outcome of asking for a human's yes on one call.
type callApproval struct {
	ok      bool
	input   *mcp.CallToolResult // set when the client is asked in chat: returned as is
	denial  string              // set when the call must be refused
	code    string
	note    string
	mfaDone bool   // the second factor was proven for this call (a code in the chat form)
	release func() // the in-flight slot taken while holding; nil when none was
}

// awaitCallApproval stops a granted call that the policy marks `approve` until one approval for
// exactly this call exists, and uses that approval up. A client that can be asked in chat is asked;
// otherwise, with request_wait set, the call is held for the answer; without it the call returns
// `pending` and the identical retry consumes the answer.
func (s *Server) awaitCallApproval(ctx context.Context, sess *mcp.ServerSession, answers mcp.InputResponseMap, client, tool string, scopes []string, in, args any, needMFA, haveSlot bool) callApproval {
	deny := func(text string) callApproval { return callApproval{denial: text, code: codePolicyDenied} }
	cfg := s.cfg()
	scope := strings.Join(scopes, " ")
	bind := bindHash(in)
	used := func(id string) callApproval {
		return callApproval{ok: true, note: fmt.Sprintf("approved by a human (request %s)", id)}
	}
	if id, ok := s.requests.ConsumeID(client, tool, scope, bind, time.Now()); ok {
		return used(id)
	}
	if _, _, fits := callCardArgs(args, cfg.RedactExtra); !fits {
		return deny(fmt.Sprintf("denied: the arguments of this %s call are too long to show a human in full (the card holds %d bytes); shorten them or split the call", tool, requestArgsMax))
	}
	req, ok := s.requests.OpenCall(time.Now(), cfg.RequestTTL, client, tool, scope, args, bind)
	if !ok {
		return deny(fmt.Sprintf("denied: %s needs approval and too many requests are open for %q", tool, client))
	}
	if chatClientOn(cfg, client) && supportsElicitation(sess) {
		ans, answered := answers[callInputKey].(*mcp.ElicitResult)
		if !answered {
			return callApproval{input: callPrompt(req, needMFA)}
		}
		if a, done := s.applyCallAnswer(req, ans, needMFA, scope, bind); done {
			return a
		}
	}
	reason := fmt.Sprintf("approval needed: %s on %s is held for a human's yes, once, for exactly these arguments", tool, orStar(scope))
	denial := requestHint(reason, req, time.Now()) + fmt.Sprintf("\n  or on the router: openwrt-mcp approve %s", req.ID)
	if cfg.RequestWait <= 0 {
		return deny(denial)
	}

	var release func()
	if !slotExempt[tool] && !haveSlot { // a hold for a grant request already took this call's slot
		var refusal string
		var ok bool
		if release, refusal, ok = s.holdSlot(ctx, client); !ok {
			return deny(denial) // this client already holds its share of slots waiting
		} else if release == nil {
			return callApproval{denial: refusal, code: codeTimeout}
		}
	}
	giveUp := func(a callApproval) callApproval {
		if release != nil {
			release()
		}
		return a
	}
	started := time.Now()
	timer := time.NewTimer(cfg.RequestWait)
	defer timer.Stop()
	tick := time.NewTicker(requestPoll)
	defer tick.Stop()
	for {
		now := time.Now()
		if got, ok := s.requests.Get(req.ID, now); ok {
			switch got.State {
			case reqDenied:
				return giveUp(deny("denied by the operator: request " + req.ID + " was refused"))
			case reqAllowed:
				if s.requests.Consume(client, tool, scope, bind, now) {
					a := used(req.ID)
					a.note = fmt.Sprintf("approved after %d s (request %s)", int(now.Sub(started).Seconds()), req.ID)
					a.release = release
					return a
				}
			case reqConsumed:
				return giveUp(deny("request " + req.ID + " was used by an identical call"))
			case reqExpired:
				return giveUp(deny(denial))
			}
		}
		select {
		case <-ctx.Done():
			return giveUp(deny("cancelled while waiting for approval of request " + req.ID))
		case <-timer.C:
			return giveUp(deny(denial)) // the request stays open: a retry after approval works
		case <-tick.C:
		}
	}
}

// applyCallAnswer settles the request from the client's answer. done is false when the answer
// decides nothing (cancel): the call then falls through to the hold. A decline refuses this call
// but, as in 8.9, never denies the request for good, because it cannot be told from a client that
// answers without showing the prompt.
func (s *Server) applyCallAnswer(r Request, ans *mcp.ElicitResult, needMFA bool, scope, bind string) (callApproval, bool) {
	now := time.Now()
	refuse := func(text string) (callApproval, bool) {
		return callApproval{denial: requestHint(text, r, now), code: codePolicyDenied}, true
	}
	switch ans.Action {
	case "decline":
		return refuse("declined in chat (or the client could not show the prompt); the request stays open")
	case "accept":
		mfaDone := false
		if needMFA {
			cfg := s.cfg()
			s.mfa.SetLimit(cfg.MFAMaxFailures, cfg.MFALockout)
			code, _ := ans.Content["code"].(string)
			if err := s.mfa.Verify(r.Client, code, now); err != nil {
				return refuse("the code was not accepted: " + err.Error() + "; the request stays open")
			}
			mfaDone = true
		}
		if _, err := s.requests.Decide(r.ID, true, chatActor, now); err != nil {
			return refuse("request " + r.ID + " was settled elsewhere: " + err.Error())
		}
		if !s.requests.Consume(r.Client, r.Tool, scope, bind, now) {
			return refuse("the approval of request " + r.ID + " was used or expired at once")
		}
		return callApproval{ok: true, mfaDone: mfaDone, note: fmt.Sprintf("approved in chat (request %s)", r.ID)}, true
	}
	return callApproval{}, false
}

// settlesOwnApply are the tools that finish a change the client was allowed to make. They need no
// grant: the tool itself refuses a token of another client (ownsPending), and the owner's yes to the
// change is the yes to keeping it. Asking again while the rollback timer runs lost good changes. What
// the owner put on them, approve_tools or mfa_tools, still holds.
var settlesOwnApply = map[string]bool{"uci_confirm": true, "uci_rollback": true}

// gate is the policy step of a call: the grant check, the approval of a missing grant (8.2, 8.9),
// then the approval of the call itself when the policy marks it `approve`. It is a method, not part
// of addTool, because addTool is generic and its body is compiled once per tool.
func (s *Server) gate(ctx context.Context, req *mcp.CallToolRequest, client, tool string, scopes []string, in, args any) approval {
	p, reason, missing := s.cfg().authoriseCall(client, tool, scopes, callBind(tool, in), time.Now())
	if p == nil && missing != "" && settlesOwnApply[tool] {
		p = &Policy{Client: client, Tools: []string{tool}, Enabled: true}
	}
	var note string
	var release func()
	var mfaDone bool
	if p == nil {
		a := s.awaitApproval(ctx, req.Session, req.Params.InputResponses, client, tool, scopes, reason, missing, in, args)
		if a.input != nil || a.p == nil {
			return a
		}
		p, release = a.p, a.release
		note = fmt.Sprintf("approved after %d s (request %s)", int(a.waited.Seconds()), a.reqID)
	}
	if s.cfg().needsApproval(client, tool, scopes, time.Now()) {
		c := s.awaitCallApproval(ctx, req.Session, req.Params.InputResponses, client, tool, scopes, in, args, s.cfg().mfaPolicy(client, tool, scopes, time.Now()) != nil, release != nil)
		if !c.ok {
			if release != nil {
				release()
			}
			return approval{input: c.input, denial: c.denial, code: c.code}
		}
		if c.release != nil {
			release = c.release
		}
		if note != "" {
			note += "; "
		}
		note += c.note
		mfaDone = c.mfaDone
	}
	return approval{p: p, release: release, note: note, mfaDone: mfaDone}
}
