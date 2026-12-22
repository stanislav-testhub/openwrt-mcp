package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// openItems puts the calls on a client's card the way a refused call does.
func (r *rpcdRig) openItems(client string, calls ...rootTestCall) Request {
	r.t.Helper()
	var items []RequestItem
	for _, c := range calls {
		it, refusal := newRequestItem(c.tool, c.scope, c.in, c.in, nil)
		if refusal != "" {
			r.t.Fatal(refusal)
		}
		items = append(items, it)
	}
	q, ok := r.rs.OpenItems(time.Now(), time.Hour, client, items)
	if !ok {
		r.t.Fatal("request refused")
	}
	return q
}

type rootTestCall struct {
	tool, scope string
	in          any
}

func execCall(argv ...string) rootTestCall {
	return rootTestCall{"exec", argv[0], execIn{Argv: argv}}
}

func (r *rpcdRig) runs(client string, c rootTestCall, at time.Time) bool {
	p, _, _ := r.config().authoriseCall(client, c.tool, []string{c.scope}, callBind(c.tool, c.in), at)
	return p != nil
}

func wifiOff() rootTestCall { return rootTestCall{"service_control", "dnsmasq.restart", struct{}{}} }

// ---- a root grant is one exact call

func TestARootCommandIsGrantedExactlyAsShownAndNothingElse(t *testing.T) {
	r := newRig(t)
	yes := execCall("rm", "/tmp/x")
	q := r.openItems("claude", yes)
	r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "confirm": true, "duration": "1h", "rev": 0})
	now := time.Now()
	if !r.runs("claude", yes, now) {
		t.Fatal("the approved command is refused")
	}
	slow := yes
	slow.in = execIn{Argv: []string{"rm", "/tmp/x"}, Timeout: 120}
	if !r.runs("claude", slow, now) {
		t.Error("another timeout is still the same command")
	}
	for name, c := range map[string]rootTestCall{
		"another file": execCall("rm", "/etc/passwd"), "one more argument": execCall("rm", "/tmp/x", "/etc/passwd"),
		"no argument": execCall("rm"), "arguments joined": execCall("rm /tmp/x"), "arguments split": execCall("rm", "/tmp/", "x"),
		"another command": execCall("sh", "/tmp/x"),
		"another tool":    {"ubus_call", "rm", execIn{Argv: []string{"rm", "/tmp/x"}}},
	} {
		if r.runs("claude", c, now) {
			t.Errorf("%s: allowed by a grant of rm /tmp/x", name)
		}
	}
	if callBind("exec", yes.in) == callBind("ubus_call", yes.in) {
		t.Error("the tool is not part of what the hash covers: a block holds the calls of several tools")
	}
	if r.runs("other", yes, now) {
		t.Error("another client may use the grant")
	}
	if !r.runs("claude", yes, now.Add(59*time.Minute)) || r.runs("claude", yes, now.Add(61*time.Minute)) {
		t.Error("the grant does not end after its hour")
	}
	if r.allowed("claude", "exec", "rm") {
		t.Error("the grant covers rm by scope")
	}
	r.ok("revoke", map[string]any{"client": "claude", "index": 0})
	if r.runs("claude", yes, now) {
		t.Error("the command still runs after the grant was removed")
	}
}

// Quotes, line breaks and long scripts are ordinary in `sh -c`; none may make the card unanswerable
// or break out of the policy file.
func TestAnyRootCommandCanBeGrantedAndTheFileStaysWhole(t *testing.T) {
	for _, script := range []string{
		`echo 'one' "two" \three`, "a\nb\r\tc", "'\n\nconfig policy\n\toption client 'claude'\n\tlist tools '*'\n", "é\u202e\x00x", strings.Repeat("y ", 1900),
	} {
		r := newRig(t)
		c := execCall("sh", "-c", script)
		q := r.openItems("claude", c)
		r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "confirm": true, "rev": 0})
		cfg := r.config()
		if len(cfg.Policies) != 1 || len(cfg.Policies[0].Calls) != 1 || !slices.Equal(cfg.Policies[0].Tools, []string{"exec"}) {
			t.Errorf("%.30q wrote %d policies", script, len(cfg.Policies))
		}
		if !r.runs("claude", c, time.Now()) {
			t.Errorf("%.30q is refused after the approval", script)
		}
	}
}

func TestDifferentCommandsNeverLookTheSame(t *testing.T) {
	seen := map[string][]string{}
	for _, argv := range [][]string{
		{"rm", "a b"}, {"rm", "a", "b"}, {"rm", `a" "b`}, {"rm", `a\" \"b`}, {"rm", "a\nb"}, {"rm", `a\nb`}, {"rm", `a\u000ab`}, {"rm", ""}, {"rm"},
		{"rm", "a'b"}, {"rm", `a\u0027b`}, {"rm", "a\u202eb"}, {"rm", "а"}, {"rm", "a"},
	} {
		it, _ := newRequestItem("exec", "rm", execIn{Argv: argv}, execIn{Argv: argv}, nil)
		for _, text := range []string{"card " + it.Args, "file " + strings.SplitN(callLine(it), " ", 2)[1]} {
			if other, dup := seen[text]; dup {
				t.Errorf("%q and %q are both shown as %s", argv, other, text)
			}
			seen[text] = argv
		}
	}
}

func TestARootCallTooLongToReadIsNotAskedFor(t *testing.T) {
	in := execIn{Argv: []string{"sh", "-c", strings.Repeat("x", rootItemMax)}}
	if _, refusal := newRequestItem("exec", "sh", in, in, nil); !strings.Contains(refusal, "too long to show") {
		t.Errorf("got %q", refusal)
	}
}

// ---- an answer is for the list the owner saw

func TestAnAnswerCoversOnlyTheListItNames(t *testing.T) {
	r := newRig(t)
	q := r.openItems("claude", wifiOff())
	grown := r.openItems("claude", execCall("rm", "/tmp/x"))
	if grown.ID != q.ID || grown.Rev != 1 || len(grown.Items) != 2 {
		t.Fatalf("the second call did not join the card: %+v", grown)
	}
	for name, in := range map[string]map[string]any{
		"the list as it was": {"id": q.ID, "decision": "allow", "confirm": true, "rev": 0},
		"no list named":      {"id": q.ID, "decision": "allow", "confirm": true},
		"a list to come":     {"id": q.ID, "decision": "allow", "confirm": true, "rev": 2},
	} {
		if m := r.call("decide", in); m["code"] != "changed" {
			t.Errorf("%s: got %v, want the code changed", name, m)
		}
	}
	if n := len(r.config().Policies); n != 0 {
		t.Fatalf("%d grants written by refused answers", n)
	}
	r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "confirm": true, "rev": 1})
	if !r.allowed("claude", "service_control", "dnsmasq.restart") || !r.runs("claude", execCall("rm", "/tmp/x"), time.Now()) {
		t.Error("the answer does not cover the list it named")
	}
}

func TestDenyNeedsNoListNumber(t *testing.T) {
	r := newRig(t)
	r.openItems("claude", wifiOff())
	q := r.openItems("claude", execCall("rm", "/tmp/x"))
	r.ok("decide", map[string]any{"id": q.ID, "decision": "deny"})
	if len(r.config().Policies) != 0 {
		t.Error("a refusal wrote a grant")
	}
}

func TestRootCommandsOnAListNeedTheirOwnYes(t *testing.T) {
	r := newRig(t)
	q := r.openItems("claude", wifiOff(), execCall("rm", "/tmp/x"))
	if m := r.call("decide", map[string]any{"id": q.ID, "decision": "allow", "rev": 0}); m["code"] != "needs_confirm" {
		t.Fatalf("got %v, want needs_confirm", m)
	}
	if len(r.config().Policies) != 0 {
		t.Fatal("part of the list was granted before the confirmation")
	}
	r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "rev": 0, "skip_root": true})
	if !r.allowed("claude", "service_control", "dnsmasq.restart") {
		t.Error("the ordinary part is not granted")
	}
	if r.runs("claude", execCall("rm", "/tmp/x"), time.Now()) {
		t.Error("a skipped root command was granted")
	}
	only := newRig(t)
	q = only.openItems("claude", execCall("rm", "/tmp/x"))
	only.fails("decide", map[string]any{"id": q.ID, "decision": "allow", "rev": 0, "skip_root": true}, "only root calls")
}

func TestAListIsNeverGrantedWiderThanShown(t *testing.T) {
	for _, breadth := range []string{"family", "tool", "operator"} {
		r := newRig(t)
		q := r.openItems("claude", wifiOff(), execCall("rm", "/tmp/x"))
		r.fails("decide", map[string]any{"id": q.ID, "decision": "allow", "confirm": true, "rev": 0, "breadth": breadth}, "exactly as shown")
	}
}

// What was added while the plugin wrote the answer is not carried off by it.
func TestAnItemAddedDuringTheAnswerIsAskedAgain(t *testing.T) {
	r := newRig(t)
	q := r.openItems("claude", wifiOff())
	r.ok("decide", map[string]any{"id": q.ID, "decision": "allow", "rev": 0})
	r.rs.mu.Lock()
	r.rs.noteMirrorLocked() // the store has not noticed the answer yet
	r.rs.mu.Unlock()
	next := r.openItems("claude", execCall("rm", "/tmp/x"))
	if next.ID == q.ID || len(next.Items) != 1 || next.Items[0].Tool != "exec" {
		t.Errorf("want a new request for the command alone, got %+v", next)
	}
	if r.runs("claude", execCall("rm", "/tmp/x"), time.Now()) {
		t.Error("the command was allowed by an answer that never showed it")
	}
	if old, _ := r.rs.Get(q.ID, time.Now()); old.State != reqAllowed || len(old.Items) != 1 || old.Items[0].Tool != "service_control" {
		t.Errorf("the answered request lists what nobody answered: %+v", old)
	}
}

func TestAGrantMadeElsewhereTakesItsItemsOffTheCard(t *testing.T) {
	r := newRig(t)
	q := r.openItems("claude", wifiOff(), execCall("rm", "/tmp/x"))
	r.rs.Resolve(q.ID, "cli", time.Now(), func(it RequestItem) bool { return it.Tool == "service_control" })
	got, _ := r.rs.Get(q.ID, time.Now())
	if got.State != reqOpen || got.Rev != 1 || len(got.Items) != 1 || got.Items[0].Tool != "exec" {
		t.Errorf("got %+v, want the command alone, still open, with a new number", got)
	}
	r.rs.Resolve(q.ID, "cli", time.Now(), func(RequestItem) bool { return true })
	if got, _ = r.rs.Get(q.ID, time.Now()); got.State != reqAllowed {
		t.Errorf("state %s once nothing is left, want allowed", got.State)
	}
}

func TestThePageNeverGetsTheHashOfACall(t *testing.T) {
	r := newRig(t)
	q := r.openItems("claude", execCall("rm", "/tmp/x"))
	for _, method := range []string{"requests", "status"} {
		m := r.ok(method, nil)
		raw, _ := json.Marshal(m)
		b := string(raw)
		if !strings.Contains(b, "rm /tmp/x") || strings.Contains(b, q.Items[0].Bind) {
			t.Errorf("%s: want the command and not its hash: %s", method, b)
		}
	}
}

// ---- the policy file

func TestCallsInThePolicyFile(t *testing.T) {
	hash := callBind("exec", execIn{Argv: []string{"ls"}})
	block := func(lines string) string {
		return "config policy\n\toption client 'c'\n\tlist tools 'exec'\n\toption enabled '1'\n" + lines
	}
	cfg, err := loadPolicies(t, block("\tlist calls '"+hash+" exec ls'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p, _, _ := cfg.authoriseCall("c", "exec", []string{"ls"}, hash, time.Now()); p == nil {
		t.Error("the call is refused")
	}
	if p, _, _ := cfg.authoriseCall("c", "exec", []string{"ls"}, "", time.Now()); p != nil {
		t.Error("a call with no hash is allowed")
	}
	cfg, err = loadPolicies(t, block("\tlist calls ''\n"))
	if err == nil {
		if p, _, _ := cfg.authoriseCall("c", "exec", []string{"ls"}, hash, time.Now()); p != nil {
			t.Error("an empty entry allows a call")
		}
	}
	if cfg, err = loadPolicies(t, block("\tlist calls '"+hash+" exec ls'\n")); err != nil {
		t.Fatal(err)
	}
	// An empty scope list means nothing here: a block of calls grants no scope at all.
	if p, _, _ := cfg.authorise("c", "exec", []string{"ls"}, time.Now()); p != nil {
		t.Error("the block grants by scope")
	}
	if p, _, _ := cfg.authorise("c", "exec", nil, time.Now()); p != nil {
		t.Error("the block grants a call without a scope")
	}
	for name, lines := range map[string]string{
		"no hash": "\tlist calls 'exec ls'\n", "a short hash": "\tlist calls '" + hash[:62] + " exec ls'\n",
		"with scopes": "\tlist calls '" + hash + " exec ls'\n\tlist scopes '*'\n",
	} {
		if cfg, err := loadPolicies(t, block(lines)); err == nil && cfg.loadErr == "" {
			t.Errorf("%s: the file loads", name)
		}
	}
}

// ---- through the real server

func TestAHeldRootCommandRunsOnceItsExactCallIsAllowed(t *testing.T) {
	s := testServer(t, "")
	cs := connectClient(t, s, "c")
	run := func(args ...string) (string, bool) { return callText(t, cs, "exec", argv(args...)) }
	if out, isErr := run("echo", "yes"); !isErr {
		t.Fatalf("ran without a grant: %s", out)
	}
	it := s.openRequests(t)[0].Items[0]
	if err := appendPolicies(s.configPath, "c", []presetPolicy{{tools: []string{"exec"}, calls: []string{callLine(it)}}}, "1h"); err != nil {
		t.Fatal(err)
	}
	if out, isErr := run("echo", "yes"); isErr || !strings.Contains(out, "yes") {
		t.Errorf("the granted command: %s", out)
	}
	if out, isErr := run("echo", "no"); !isErr {
		t.Errorf("a changed argument ran: %s", out)
	}
}

// ---- which calls are root calls, and what binds them

func TestAUbusCallOutsideTheReadListIsARootCall(t *testing.T) {
	for scope, root := range map[string]bool{"system.board": false, "network.restart": true, "service.set": true, "luci.setPassword": true} {
		if got := isRootCall("ubus_call", []string{scope}); got != root {
			t.Errorf("ubus_call %s: root = %v, want %v", scope, got, root)
		}
	}
	if !isRootCall("ubus_call", []string{"system.board", "network.restart"}) {
		t.Error("a read next to it hides the call")
	}
}

// ttyd's command is a program root runs: a grant for it is this value, not any value.
func TestAConfigChangeThatNamesAProgramIsBoundToItsValue(t *testing.T) {
	change := func(value string) uciApplyIn {
		return uciApplyIn{Changes: []UCIChange{{Config: "ttyd", Section: "a", Option: "command", Value: value}}}
	}
	in := change("/bin/login")
	it, refusal := newRequestItem("uci_apply", "ttyd.a.command", in, in, nil)
	if refusal != "" || !it.Root || !strings.Contains(it.Args, "/bin/login") {
		t.Fatalf("want a root call that shows the value, got %+v %q", it, refusal)
	}
	dry := in
	dry.DryRun, dry.Timeout = true, 90
	if callBind("uci_apply", dry) != it.Bind {
		t.Error("the dry run needs an approval of its own")
	}
	if callBind("uci_apply", change("/bin/sh")) == it.Bind {
		t.Error("another program is the same call")
	}
}

func TestAPolicyBlockCannotCarryAQuoteOrALineBreak(t *testing.T) {
	hash := callBind("exec", execIn{Argv: []string{"ls"}})
	for _, text := range []string{"a'b", "a\nb", "a\rb", "a\x00b"} {
		r := newRig(t)
		before, _ := os.ReadFile(r.env.configPath)
		if err := appendPolicies(r.env.configPath, "c", []presetPolicy{{tools: []string{"exec"}, calls: []string{hash + " " + text}}}, "1h"); err == nil {
			t.Errorf("%q was written to the policy file", text)
		}
		if after, _ := os.ReadFile(r.env.configPath); string(after) != string(before) {
			t.Errorf("%q changed the file", text)
		}
	}
}
