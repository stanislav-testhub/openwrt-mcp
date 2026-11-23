package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ROADMAP 6.1, docs/per-call-approval.md. A call that a grant already covers can still be held for a
// human's yes: the policy marks a tool or a scope `approve`.

func loadPolicies(t *testing.T, policies string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "openwrt-mcp")
	if err := os.WriteFile(p, []byte("config server\n\toption socket ''\n"+policies), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(p)
}

func TestApproveTools_AreReadFromListAndOption(t *testing.T) {
	cfg, err := loadPolicies(t, policyFor("c", []string{"exec", "uci_get"}, "*")+
		"\tlist approve_tools 'exec'\n\toption approve_tools 'uci_get'\n")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tool := range []string{"exec", "uci_get"} {
		if !cfg.needsApproval("c", tool, []string{"x"}, now) {
			t.Errorf("%s: no approval wanted, the policy lists it", tool)
		}
	}
	if cfg.needsApproval("c", "logread", []string{"x"}, now) {
		t.Error("an unlisted tool wants approval")
	}
}

func TestApproveScopes_MatchTheCallsScopeByGlob(t *testing.T) {
	cfg, err := loadPolicies(t, policyFor("c", []string{"uci_apply"}, "*")+"\tlist approve_scopes 'firewall.*'\n")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if !cfg.needsApproval("c", "uci_apply", []string{"network.lan", "firewall.zone1"}, now) {
		t.Error("one scope matching the glob must be enough")
	}
	if cfg.needsApproval("c", "uci_apply", []string{"network.lan"}, now) {
		t.Error("no scope matches, no approval")
	}
}

func TestApproveIsOffByDefault(t *testing.T) {
	cfg, err := loadPolicies(t, policyFor("c", []string{"exec"}, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.needsApproval("c", "exec", []string{"ls"}, time.Now()) {
		t.Error("a config without approve_* wants approval")
	}
}

func TestApproveToolsMustNameAToolThePolicyGrants(t *testing.T) {
	if _, err := loadPolicies(t, policyFor("c", []string{"uci_get"}, "*")+"\tlist approve_tools 'exec'\n"); err == nil {
		t.Error("approve_tools naming an ungranted tool loaded: a typo would silently gate nothing")
	}
	if _, err := loadPolicies(t, policyFor("c", []string{"uci_get"}, "*")+"\tlist approve_tools '*'\n"); err != nil {
		t.Errorf("'*' must be accepted: %v", err)
	}
}

// Approval is a restriction, so it holds whichever policy grants the call: a timed grant from a chat
// answer or a second policy for the same client must not lift it.
func TestApproveHoldsWhicheverPolicyGrantsTheCall(t *testing.T) {
	cfg, err := loadPolicies(t, policyFor("c", []string{"exec"}, "ls")+"\tlist approve_tools 'exec'\n"+
		policyFor("c", []string{"exec"}, "ls")+"\toption expires '2999-01-01'\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.needsApproval("c", "exec", []string{"ls"}, time.Now()) {
		t.Error("a second policy without approve_tools lifted the approval")
	}
	if cfg.needsApproval("other", "exec", []string{"ls"}, time.Now()) {
		t.Error("approval leaked to another client")
	}
}

func TestApproveIgnoresDisabledAndExpiredPolicies(t *testing.T) {
	cfg, err := loadPolicies(t, policyFor("c", []string{"exec"}, "*")+"\tlist approve_tools 'exec'\n\toption expires '2000-01-01'\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.needsApproval("c", "exec", []string{"ls"}, time.Now()) {
		t.Error("an expired policy still holds calls")
	}
}

// ---- the store: one-shot tokens bound to the arguments

const tokenTTL = 5 * time.Minute

func openCallReq(rs *RequestStore, now time.Time, client, tool, scope, bind string) Request {
	r, _ := rs.OpenCall(now, tokenTTL, client, tool, scope, map[string]any{"cmd": bind}, bind)
	return r
}

func TestACallRequestIsOneRequestPerArguments(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	a := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	a2 := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	b := openCallReq(rs, now, "c", "exec", "ls", "args-b")
	if a.ID != a2.ID {
		t.Error("the same call twice opened two cards")
	}
	if a.ID == b.ID {
		t.Error("two different calls share one card: approving one would approve the other")
	}
	if a.Kind != kindCall {
		t.Errorf("kind = %q, want %q", a.Kind, kindCall)
	}
}

func TestAnApprovalIsConsumedExactlyOnce(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	r := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	if rs.Consume("c", "exec", "ls", "args-a", now) {
		t.Fatal("an undecided request was consumed")
	}
	if _, err := rs.Decide(r.ID, true, "luci", now); err != nil {
		t.Fatal(err)
	}
	if !rs.Consume("c", "exec", "ls", "args-a", now) {
		t.Fatal("an allowed call was not consumed")
	}
	if rs.Consume("c", "exec", "ls", "args-a", now) {
		t.Error("the same approval was consumed twice")
	}
	if got, _ := rs.Get(r.ID, now); got.State != reqConsumed {
		t.Errorf("state = %q, want consumed", got.State)
	}
}

func TestEightIdenticalCallsConsumeOneApproval(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	r := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	rs.Decide(r.ID, true, "luci", now)
	var won, start sync.WaitGroup
	var n atomic.Int32
	start.Add(1)
	for i := 0; i < 8; i++ {
		won.Add(1)
		go func() {
			defer won.Done()
			start.Wait()
			if rs.Consume("c", "exec", "ls", "args-a", now) {
				n.Add(1)
			}
		}()
	}
	start.Done()
	won.Wait()
	if n.Load() != 1 {
		t.Errorf("%d of 8 concurrent calls consumed the approval, want exactly 1", n.Load())
	}
}

func TestAnApprovalDoesNotMatchChangedArgumentsAnotherClientOrAnotherTool(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	r := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	rs.Decide(r.ID, true, "luci", now)
	for _, tc := range []struct{ client, tool, scope, bind string }{
		{"c", "exec", "ls", "args-b"},
		{"other", "exec", "ls", "args-a"},
		{"c", "uci_apply", "ls", "args-a"},
		{"c", "exec", "rm", "args-a"},
	} {
		if rs.Consume(tc.client, tc.tool, tc.scope, tc.bind, now) {
			t.Errorf("approval matched %+v", tc)
		}
	}
	if !rs.Consume("c", "exec", "ls", "args-a", now) {
		t.Error("the refused attempts used the approval up")
	}
}

func TestADeniedOrExpiredApprovalIsNotConsumed(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	d := openCallReq(rs, now, "c", "exec", "ls", "args-d")
	rs.Decide(d.ID, false, "luci", now)
	if rs.Consume("c", "exec", "ls", "args-d", now) {
		t.Error("a denied call was consumed")
	}
	e := openCallReq(rs, now, "c", "exec", "ls", "args-e")
	rs.Decide(e.ID, true, "luci", now)
	if rs.Consume("c", "exec", "ls", "args-e", now.Add(tokenTTL+time.Second)) {
		t.Error("an approval was used after its time ran out")
	}
}

// The clock for the token starts at the decision, not at the question: a human who answers on the
// last minute still gives the retry its full time.
func TestTheApprovalTimeStartsAtTheDecision(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	r := openCallReq(rs, now, "c", "exec", "ls", "args-a")
	late := now.Add(tokenTTL - time.Second)
	rs.Decide(r.ID, true, "luci", late)
	if !rs.Consume("c", "exec", "ls", "args-a", late.Add(tokenTTL-time.Second)) {
		t.Error("the approval expired before its time from the decision")
	}
}

func TestACallApprovalSupersedesNothingAndDoesNotTouchGrantRequests(t *testing.T) {
	rs, _ := newStore(t)
	now := time.Now()
	g, _ := rs.Open(now, tokenTTL, "c", "exec", "ls", nil)
	openCallReq(rs, now, "c", "exec", "ls", "args-a")
	if got, _ := rs.Get(g.ID, now); got.State != reqOpen {
		t.Errorf("a call request closed the grant request: %q", got.State)
	}
	rs.Decide(g.ID, true, "luci", now)
	if rs.Consume("c", "exec", "ls", "args-a", now) {
		t.Error("an approved grant request consumed as a call approval")
	}
}

// ---- the gate in a call

// approveServer grants client c uci_get on wireless, marks uci_get `approve`, and holds for `wait`.
func approveServer(t *testing.T, wait string, extra string) (*Server, *fakeRouter) {
	t.Helper()
	fastPoll(t)
	f := newFakeRouter(t)
	f.on("uci show wireless", "wireless.radio0=wifi-device")
	f.on("uci show network", "network.lan=interface")
	return testServer(t, "\toption request_wait '"+wait+"'\n"+extra+
		policyFor("c", []string{"uci_get"}, "wireless", "network")+"\tlist approve_tools 'uci_get'\n"), f
}

var netCall = map[string]any{"config": "network"}

func TestAGrantedCallOnAnApproveToolWaitsForAHuman(t *testing.T) {
	s, f := approveServer(t, "5", "")
	res := callAsync(t, connectClient(t, s, "c"), context.Background(), "uci_get", uciGetCall)
	expectPending(t, res, "a granted call that needs approval")
	if f.ran("uci") {
		t.Fatal("the tool ran before a human approved it")
	}
	req := waitForOpenRequest(t, s)
	if req.Kind != kindCall || req.Tool != "uci_get" || req.Client != "c" {
		t.Fatalf("request = %+v, want a call request for c's uci_get", req)
	}
	if _, err := s.requests.Decide(req.ID, true, "luci", time.Now()); err != nil {
		t.Fatal(err)
	}
	r := expectResult(t, res, "after the approval")
	if r.isErr || !strings.Contains(r.text, "wireless.radio0") {
		t.Errorf("approved call: %+v, want the tool's output", r)
	}
	if !strings.Contains(r.text, "approved") || !strings.Contains(r.text, req.ID) {
		t.Errorf("result %q does not say it ran under approval %s", r.text, req.ID)
	}
	if got, _ := s.requests.Get(req.ID, time.Now()); got.State != reqConsumed {
		t.Errorf("state after the run = %q, want consumed", got.State)
	}
	if grants := timedGrants(s); len(grants) != 0 {
		t.Errorf("an approval wrote a grant: %+v", grants)
	}
}

func TestADeniedCallApprovalEndsTheHeldCall(t *testing.T) {
	s, f := approveServer(t, "5", "")
	res := callAsync(t, connectClient(t, s, "c"), context.Background(), "uci_get", uciGetCall)
	req := waitForOpenRequest(t, s)
	s.requests.Decide(req.ID, false, "luci", time.Now())
	r := expectResult(t, res, "after the denial")
	if !r.isErr || !strings.Contains(r.text, "denied") || f.ran("uci") {
		t.Errorf("denied approval: %+v (ran %v), want a refusal and no run", r, f.ran("uci"))
	}
}

func TestWithoutWaitingTheCallReturnsPendingAndTheRetryConsumesTheApproval(t *testing.T) {
	s, f := approveServer(t, "0", "")
	cs := connectClient(t, s, "c")
	out, isErr := callText(t, cs, "uci_get", uciGetCall)
	req := waitForOpenRequest(t, s)
	if !isErr || !strings.Contains(out, req.ID) || !strings.Contains(out, "approve") || f.ran("uci") {
		t.Fatalf("first call: %q (err %v, ran %v), want a pending refusal naming %s", out, isErr, f.ran("uci"), req.ID)
	}
	s.requests.Decide(req.ID, true, "cli", time.Now())
	if out, isErr := callText(t, cs, "uci_get", uciGetCall); isErr || !strings.Contains(out, "wireless.radio0") {
		t.Fatalf("retry after approval: %q (err %v)", out, isErr)
	}
	if _, isErr := callText(t, cs, "uci_get", uciGetCall); !isErr {
		t.Error("the approval was good for a second call")
	}
}

func TestAnApprovalDoesNotCoverChangedArguments(t *testing.T) {
	s, f := approveServer(t, "0", "")
	cs := connectClient(t, s, "c")
	callText(t, cs, "uci_get", uciGetCall)
	s.requests.Decide(waitForOpenRequest(t, s).ID, true, "cli", time.Now())
	if out, isErr := callText(t, cs, "uci_get", netCall); !isErr {
		t.Fatalf("a call with other arguments used the approval: %q", out)
	}
	if f.ran("uci show network") {
		t.Error("the tool ran with arguments nobody approved")
	}
	if out, isErr := callText(t, cs, "uci_get", uciGetCall); isErr {
		t.Errorf("the approved call was refused after another call failed: %q", out)
	}
}

func TestAnApprovedCallStillNeedsItsSecondFactorAfterApproval(t *testing.T) {
	fastPoll(t)
	f := newFakeRouter(t)
	f.on("uci show wireless", "wireless.radio0=wifi-device")
	s := testServer(t, policyFor("c", []string{"uci_get"}, "wireless")+"\tlist approve_tools 'uci_get'\n\tlist mfa_tools 'uci_get'\n")
	cs := connectClient(t, s, "c")
	callText(t, cs, "uci_get", uciGetCall)
	s.requests.Decide(waitForOpenRequest(t, s).ID, true, "cli", time.Now())
	out, isErr := callText(t, cs, "uci_get", uciGetCall)
	if !isErr || !strings.Contains(out, "second factor") || f.ran("uci show wireless") {
		t.Errorf("approved call on an MFA tool: %q (err %v)", out, isErr)
	}
}

// A refusal before the approval step (floor, rules, deny gate) must not open a card for the owner.
func TestARefusedCallOpensNoApprovalCard(t *testing.T) {
	fastPoll(t)
	newFakeRouter(t)
	s := testServer(t, "\toption request_wait '5'\n"+policyFor("c", []string{"exec"}, "*")+"\tlist approve_tools 'exec'\n")
	out, isErr := callText(t, connectClient(t, s, "c"), "exec", map[string]any{"argv": []string{"openwrt-mcp", "allow", "c", "@all"}})
	if !isErr || !strings.Contains(out, "denied") {
		t.Fatalf("floor call: %q (err %v), want a refusal", out, isErr)
	}
	if n := len(s.requests.List(time.Now())); n != 0 {
		t.Errorf("a refused call opened %d request(s)", n)
	}
}

// Approval is no way round a missing grant: a call with no grant is the usual request, and a grant
// does not skip the approval that follows it.
func TestACallWithNoGrantStillOpensTheGrantRequestFirst(t *testing.T) {
	s, _ := approveServer(t, "0", "")
	callText(t, connectClient(t, s, "c"), "uci_get", map[string]any{"config": "firewall"})
	req := waitForOpenRequest(t, s)
	if req.Kind != "" {
		t.Errorf("request kind %q, want a grant request for the uncovered scope", req.Kind)
	}
}

func TestEveryApprovalStepIsAudited(t *testing.T) {
	s, _ := approveServer(t, "0", "")
	cs := connectClient(t, s, "c")
	callText(t, cs, "uci_get", uciGetCall)
	s.requests.Decide(waitForOpenRequest(t, s).ID, true, "cli", time.Now())
	callText(t, cs, "uci_get", uciGetCall)
	audit := auditFile(t, s)
	for _, want := range []string{`"tool":"request"`, `"tool":"decide"`, `"tool":"consume"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit lacks %s:\n%s", want, audit)
		}
	}
}

// ---- chat

func chatApproveServer(t *testing.T, extraPolicy string, serverOpts string) *Server {
	t.Helper()
	fastPoll(t)
	f := newFakeRouter(t)
	f.on("ls", "files")
	return testServer(t, "\toption request_wait '5'\n"+chatOn+serverOpts+
		policyFor("c", []string{"exec"}, "ls")+"\tlist approve_tools 'exec'\n"+extraPolicy)
}

var lsCall = map[string]any{"argv": []string{"ls", "/"}}

// An exec is a root shell, which chat never grants (8.9). Approving one exact call widens nothing, and
// it is the case the feature is for.
func TestChatApprovesOneExactExecCallOnce(t *testing.T) {
	s := chatApproveServer(t, "", "")
	c := connectChat(t, s, "c", acceptDef)
	res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "approved exec")
	if res.isErr || !strings.Contains(res.text, "files") {
		t.Fatalf("chat-approved exec: %+v, want its output", res)
	}
	if c.asked.Load() != 1 {
		t.Errorf("asked %d times, want 1", c.asked.Load())
	}
	m := c.lastMessage()
	for _, want := range []string{"exec", "ls", "once"} {
		if !strings.Contains(m, want) {
			t.Errorf("prompt %q does not say %q", m, want)
		}
	}
	if g := timedGrants(s); len(g) != 0 {
		t.Errorf("a chat approval of one call wrote a grant: %+v", g)
	}
	r := s.requests.List(time.Now())[0]
	if r.Kind != kindCall || r.State != reqConsumed || r.Decider != chatActor {
		t.Errorf("request = %+v, want a call request decided by chat and consumed", r)
	}
	// The next identical call is asked again: the approval is gone.
	expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "second call")
	if c.asked.Load() != 2 {
		t.Errorf("the second identical call was not asked (asked %d)", c.asked.Load())
	}
}

func TestTheCallPromptOffersNoDurationAndNoCodeWithoutASecondFactor(t *testing.T) {
	m := callPrompt(Request{ID: "r1", Client: "c", Tool: "exec", Scope: "ls", Args: `{"argv":["ls","/"]}`}, false)
	props := promptProps(t, m)
	if _, ok := props["duration"]; ok {
		t.Error("a one-call approval offers a duration")
	}
	if _, ok := props["code"]; ok {
		t.Error("the prompt asks for a code the policy does not need")
	}
	props = promptProps(t, callPrompt(Request{ID: "r1"}, true))
	if _, ok := props["code"]; !ok {
		t.Error("a tool behind a second factor must ask for the code")
	}
}

func promptProps(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	p, ok := res.InputRequests[callInputKey].(*mcp.ElicitParams)
	if !ok {
		t.Fatalf("no %s prompt in %+v", callInputKey, res.InputRequests)
	}
	return p.RequestedSchema.(map[string]any)["properties"].(map[string]any)
}

func TestChatDeclineRefusesTheCallAndKeepsTheRequestForLuCI(t *testing.T) {
	s := chatApproveServer(t, "", "")
	c := connectChat(t, s, "c", &mcp.ElicitResult{Action: "decline"})
	res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "declined exec")
	req := s.requests.List(time.Now())[0]
	if !res.isErr || req.State != reqOpen || !strings.Contains(res.text, "declined in chat") || !strings.Contains(res.text, req.ID) {
		t.Errorf("declined: %+v with request %+v, want a refusal naming the open request", res, req)
	}
}

const withFactor = "\tlist mfa_tools 'exec'\n"

func chatFactorServer(t *testing.T) *Server {
	t.Helper()
	s := chatApproveServer(t, withFactor, "")
	if _, _, err := s.mfa.Enrol("c", "openwrt-mcp", "testrouter"); err != nil {
		t.Fatal(err)
	}
	return s
}

func acceptWithCode(code string) *mcp.ElicitResult {
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"code": code}}
}

// The code goes from the person to the daemon through the prompt, not through the model, so for a
// tool behind a second factor it is what makes a chat answer the human's.
func TestChatNeedsTheCodeForAToolBehindASecondFactor(t *testing.T) {
	s := chatFactorServer(t)
	c := connectChat(t, s, "c", acceptDef) // accepts, but gives no code
	res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "no code")
	req := s.requests.List(time.Now())[0]
	if !res.isErr || req.State != reqOpen || strings.Contains(res.text, "files") {
		t.Errorf("accept without a code: %+v, request %+v, want a refusal and the request still open", res, req)
	}
}

func TestChatWithTheRightCodeApprovesThisCallWithoutOpeningTheWindow(t *testing.T) {
	s := chatFactorServer(t)
	c := connectChat(t, s, "c", acceptWithCode(codeNow(t, s.mfa, "c", time.Now())))
	res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "right code")
	if res.isErr || !strings.Contains(res.text, "files") {
		t.Fatalf("a right code was refused: %+v", res)
	}
	if _, open := s.mfa.UnlockedUntil("c", time.Now()); open {
		t.Error("approving one call opened the unlock window for every call")
	}
}

func TestChatWrongCodesAreCountedAndLockTheClientOut(t *testing.T) {
	s := chatFactorServer(t)
	good := codeNow(t, s.mfa, "c", time.Now())
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}
	c := connectChat(t, s, "c", acceptWithCode(wrong))
	for i := 0; i < defaultMFAMaxFailures; i++ {
		res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "wrong code")
		if !res.isErr {
			t.Fatalf("attempt %d with a wrong code went through: %q", i, res.text)
		}
	}
	if _, _, err := s.mfaUnlock("c", good, time.Now()); err == nil {
		t.Error("after the failures a right code still opened the window: the chat form has its own, unlimited guess budget")
	}
}

func TestAChatCodeCannotBeUsedTwice(t *testing.T) {
	s := chatFactorServer(t)
	code := codeNow(t, s.mfa, "c", time.Now())
	c := connectChat(t, s, "c", acceptWithCode(code))
	if res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "first"); res.isErr {
		t.Fatalf("first use: %+v", res)
	}
	if res := expectResult(t, callAsync(t, c.ClientSession, context.Background(), "exec", lsCall), "replay"); !res.isErr {
		t.Error("the same code approved a second call")
	}
}

func TestChatDoesNotAskAClientThatCannotElicitOrWhenSwitchedOff(t *testing.T) {
	s := chatApproveServer(t, "", "")
	heldStill(t, s, connectChat(t, s, "c", nil), "exec", lsCall, 0)
	off := chatApproveServer(t, "", "")
	o, _ := os.ReadFile(off.configPath)
	os.WriteFile(off.configPath, []byte(strings.Replace(string(o), chatOn, "", 1)), 0o600)
	future := time.Now().Add(3 * time.Second)
	os.Chtimes(off.configPath, future, future)
	heldStill(t, off, connectChat(t, off, "c", acceptDef), "exec", lsCall, 0)
}

// ---- LuCI and the CLI answer a call request through rpcd's decide

func rigWithApprove(t *testing.T) *rpcdRig {
	t.Helper()
	r := newRig(t)
	b, _ := os.ReadFile(r.env.configPath)
	pol := policyFor("claude", []string{"exec"}, "ls") + "\tlist approve_tools 'exec'\n"
	if err := os.WriteFile(r.env.configPath, append(b, []byte("\n"+pol)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rpcdRig) openCall() Request {
	r.t.Helper()
	req, ok := r.rs.OpenCall(time.Now(), 10*time.Minute, "claude", "exec", "ls", map[string]any{"argv": []string{"ls"}}, "bind-1")
	if !ok {
		r.t.Fatal("request refused")
	}
	return req
}

// A decision on a call request settles that one call. It must never write a grant: the policy
// already covers the call, and the point is that the grant is not widened.
func TestDecideOnACallRequestWritesNoGrantWhateverBreadthIsAsked(t *testing.T) {
	r := rigWithApprove(t)
	before, _ := os.ReadFile(r.env.configPath)
	q := r.openCall()
	r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "breadth": "tool", "duration": "8h"})
	after, _ := os.ReadFile(r.env.configPath)
	if string(before) != string(after) {
		t.Fatalf("approving one call rewrote the policy:\n%s", after)
	}
	if !r.rs.Consume("claude", "exec", "ls", "bind-1", time.Now()) {
		t.Error("the daemon cannot use the approval the plugin wrote")
	}
}

func TestDecideCanDenyACallRequest(t *testing.T) {
	r := rigWithApprove(t)
	q := r.openCall()
	r.ok("decide", map[string]any{"id": q.ID, "decision": "deny"})
	if got, _ := r.rs.Get(q.ID, time.Now()); got.State != reqDenied {
		t.Errorf("state = %s, want denied", got.State)
	}
	if r.rs.Consume("claude", "exec", "ls", "bind-1", time.Now()) {
		t.Error("a denied call request was consumed")
	}
}

// What the owner does in LuCI, end to end: a held call in the daemon, the answer from the plugin's
// process, the call runs.
func TestAHeldCallRunsWhenTheRpcdPluginApprovesIt(t *testing.T) {
	fastPoll(t)
	f := newFakeRouter(t)
	f.on("ls", "files")
	s := testServer(t, "\toption request_wait '5'\n"+policyFor("c", []string{"exec"}, "ls")+"\tlist approve_tools 'exec'\n")
	res := callAsync(t, connectClient(t, s, "c"), context.Background(), "exec", lsCall)
	expectPending(t, res, "a call waiting for approval")
	req := waitForOpenRequest(t, s)

	before, _ := os.ReadFile(s.configPath)
	env := rpcdEnv{configPath: s.configPath, statePath: filepath.Dir(s.configPath), requestsPath: sysPath(requestsPath), now: time.Now}
	var out bytes.Buffer
	body, _ := json.Marshal(map[string]any{"id": req.ID, "decision": "allow"})
	if code := runRpcd(env, []string{"call", "decide"}, bytes.NewReader(body), &out); code != 0 || strings.Contains(out.String(), "error") {
		t.Fatalf("decide: exit %d, %s", code, out.String())
	}
	r := expectResult(t, res, "after the plugin approved")
	if r.isErr || !strings.Contains(r.text, "files") {
		t.Errorf("the held call after a LuCI approval: %+v", r)
	}
	if after, _ := os.ReadFile(s.configPath); string(before) != string(after) {
		t.Errorf("the approval changed the policy:\n%s", after)
	}
}

// ---- the command line

func TestCLIApproveSettlesACallRequestAndDenyRefusesIt(t *testing.T) {
	r := rigWithApprove(t)
	q := r.openCall()
	if msg, err := cliDecide(r.env, q.ID, true); err != nil || !strings.Contains(msg, q.ID) {
		t.Fatalf("approve: %q, %v", msg, err)
	}
	if !r.rs.Consume("claude", "exec", "ls", "bind-1", time.Now()) {
		t.Error("the call was not approved")
	}
	d, _ := r.rs.OpenCall(time.Now(), 10*time.Minute, "claude", "exec", "ls", nil, "bind-2")
	if _, err := cliDecide(r.env, d.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.rs.Get(d.ID, time.Now()); got.State != reqDenied {
		t.Errorf("state = %s, want denied", got.State)
	}
}

// A request for a grant is answered with `allow`, which names client, tool, scope and time: approve
// would have to guess all four, and one word must not widen a policy.
func TestCLIApproveRefusesAGrantRequest(t *testing.T) {
	r := rigWithApprove(t)
	g := r.open("claude", "uci_apply", "dhcp.*")
	before, _ := os.ReadFile(r.env.configPath)
	if _, err := cliDecide(r.env, g.ID, true); err == nil || !strings.Contains(err.Error(), "allow") {
		t.Errorf("approve on a grant request: %v, want a pointer to `allow`", err)
	}
	if after, _ := os.ReadFile(r.env.configPath); string(before) != string(after) {
		t.Error("approve wrote a grant")
	}
	if _, err := cliDecide(r.env, "ffffffff", true); err == nil {
		t.Error("approve on an unknown request succeeded")
	}
}

// The grant that covers a call is what makes it a call request, so the page must not show it as
// "already allowed by a grant", which is what an open grant request becomes once a grant covers it.
func TestAnOpenCallRequestStaysOpenOnTheLuCIPage(t *testing.T) {
	r := rigWithApprove(t)
	q := r.openCall()
	st := r.ok("status", map[string]any{})
	var found map[string]any
	for _, x := range st["requests"].([]any) {
		if m := x.(map[string]any); m["id"] == q.ID {
			found = m
		}
	}
	if found == nil {
		t.Fatalf("request %s is not listed: %v", q.ID, st["requests"])
	}
	if found["state"] != "open" || found["kind"] != "call" {
		t.Errorf("listed as state %v kind %v, want open call", found["state"], found["kind"])
	}
}

func TestThePushPayloadSaysWhenTheRequestIsForOneCall(t *testing.T) {
	b, _ := json.Marshal(pushPayload{Event: "request", Kind: kindCall})
	if !strings.Contains(string(b), `"kind":"call"`) {
		t.Errorf("payload %s does not carry the kind", b)
	}
	b, _ = json.Marshal(pushPayload{Event: "request"})
	if strings.Contains(string(b), "kind") {
		t.Errorf("a grant request changed its payload: %s", b)
	}
}

func TestPoliciesListsWhatNeedsApproval(t *testing.T) {
	c := newCLI(t)
	if err := os.WriteFile(c.config, []byte(policyFor("claude-code", []string{"exec", "uci_apply"}, "*")+
		"\tlist approve_tools 'exec'\n\tlist approve_scopes 'firewall.*'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code := c.run("policies")
	if code != 0 || !strings.Contains(out, "approve: tools exec; scopes firewall.*") {
		t.Errorf("policies (exit %d) = %q, want the approve line", code, out)
	}
}

func TestThePendingMessageNamesTheCommandOnTheRouter(t *testing.T) {
	s, _ := approveServer(t, "0", "")
	out, isErr := callText(t, connectClient(t, s, "c"), "uci_get", uciGetCall)
	req := waitForOpenRequest(t, s)
	if !isErr || !strings.Contains(out, "openwrt-mcp approve "+req.ID) {
		t.Errorf("pending message %q does not give `openwrt-mcp approve %s`", out, req.ID)
	}
}

// ---- the card shows every argument the approval is bound to (audit 6.7, card)

// An 8-bit OSC (U+009D) in one argv element and its terminator (U+009C) in a later one used to make
// the card drop everything in between, while the approval was bound to, and ran, the full argv.
func TestACallCardEscapesHiddenCharactersInsteadOfDroppingThem(t *testing.T) {
	rs, _ := newStore(t)
	argv := []string{"rm", "-f", "/tmp/x\u009d", "/srv/HIDDEN-TARGET", "\u009c", "a‮b", "c​d", "e\U000e0041f"}
	r, ok := rs.OpenCall(t0, ttl10, "c", "exec", "rm", map[string]any{"argv": argv}, "bind")
	if !ok {
		t.Fatal("the call card was not opened")
	}
	for _, want := range []string{"HIDDEN-TARGET", `\u009d`, `\u009c`, `\u202e`, `\u200b`, `\U000e0041`} {
		if !strings.Contains(r.Args, want) {
			t.Errorf("card %q does not show %q", r.Args, want)
		}
	}
	for _, bad := range []rune{0x9d, 0x9c, 0x202e, 0x200b, 0xe0041} {
		if strings.ContainsRune(r.Args, bad) {
			t.Errorf("card %q carries the raw character U+%04X", r.Args, bad)
		}
	}
}

// A literal backslash-u in an argument is not mistaken for an escaped control character.
func TestACallCardKeepsALiteralBackslashDistinctFromAnEscape(t *testing.T) {
	rs, _ := newStore(t)
	lit, _ := rs.OpenCall(t0, ttl10, "c", "exec", "x", map[string]any{"argv": []string{`\u009d`}}, "b1")
	raw, _ := rs.OpenCall(t0, ttl10, "c", "exec", "x", map[string]any{"argv": []string{"\u009d"}}, "b2")
	if lit.Args == raw.Args {
		t.Errorf("a literal %q and a real U+009D show the same card %q", `\u009d`, lit.Args)
	}
}

// A call card is never cut: a call whose arguments do not fit is refused before a card is opened.
func TestACallCardThatDoesNotFitIsNotOpened(t *testing.T) {
	rs, _ := newStore(t)
	if _, ok := rs.OpenCall(t0, ttl10, "c", "exec", "x", map[string]any{"argv": []string{strings.Repeat("a", 600), "TAIL"}}, "b"); ok {
		t.Error("a call card longer than the cap was opened (it would be cut and hide the tail)")
	}
}

func TestAnApproveCallWithArgumentsTooLongToShowIsRefusedWithItsOwnReason(t *testing.T) {
	fastPoll(t)
	f := newFakeRouter(t)
	f.on("rm", "")
	s := testServer(t, "\toption request_wait '0'\n"+policyFor("c", []string{"exec"}, "rm")+"\tlist approve_tools 'exec'\n")
	out, isErr := callText(t, connectClient(t, s, "c"), "exec", map[string]any{"argv": []string{"rm", strings.Repeat("a", 600), "TAIL"}})
	if !isErr || !strings.Contains(out, "too long") || strings.Contains(out, "too many requests") {
		t.Fatalf("long approve call: %q (err %v), want a refusal that says the arguments are too long", out, isErr)
	}
	if n := len(s.requests.List(time.Now())); n != 0 || f.ran("rm") {
		t.Errorf("a call too long to show opened %d request(s), ran %v", n, f.ran("rm"))
	}
}

// The chat prompt never cuts or re-cleans the arguments, however long the head is.
func TestTheCallPromptCarriesTheWholeCardText(t *testing.T) {
	args := `{"argv":["` + strings.Repeat("a", requestArgsMax-20) + `","TAIL"]}`
	long := strings.Repeat("n", 200)
	res := callPrompt(Request{ID: "r1", Client: long, Tool: "exec", Scope: long, Args: args}, false)
	m := res.InputRequests[callInputKey].(*mcp.ElicitParams).Message
	if !strings.HasSuffix(m, args) {
		t.Errorf("chat prompt does not end in the full card text: ...%q", m[max(0, len(m)-60):])
	}
}
