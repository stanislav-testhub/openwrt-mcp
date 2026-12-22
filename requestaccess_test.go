package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func call(tool string, args map[string]any) map[string]any {
	return map[string]any{"tool": tool, "arguments": args}
}

func uciSet(path, value string) map[string]any {
	p := strings.Split(path, ".")
	return map[string]any{"config": p[0], "section": p[1], "option": p[2], "value": value}
}

func argv(words ...string) map[string]any { return map[string]any{"argv": words} }

// The task of 2026-12-10, which took 28 cards: a package, changes in three configs, a script and an
// undo. It is one request, whose items are what the real calls need.
func TestOneTaskIsOneRequest(t *testing.T) {
	s := testServer(t, boardPolicy())
	var told int
	s.requests.onNew = func(Request) { told++ }
	cs := connectClient(t, s, "c")
	start := time.Now()
	changes := []any{
		map[string]any{"config": "network", "section": "gvpn", "op": "create", "type": "interface"},
		uciSet("network.gvpn.proto", "none"), uciSet("firewall.gvpn.input", "REJECT"), uciSet("dhcp.guest.dhcp_option", "6,10.0.0.1"),
	}
	out, isErr := callText(t, cs, "request_access", map[string]any{"calls": []any{
		call("pkg_change", map[string]any{"action": "add", "packages": []string{"openvpn-openssl"}, "commit": true}),
		call("uci_apply", map[string]any{"changes": changes}),
		call("uci_confirm", map[string]any{"token": "x"}),
		call("exec", argv("/usr/bin/vpn.sh", "up")),
		call("exec", argv("/usr/bin/vpn.sh", "down")),
		call("service_control", map[string]any{"name": "cron", "action": "restart"}),
		call("pkg_change", map[string]any{"action": "del", "packages": []string{"openvpn-openssl"}, "commit": true}),
	}})
	if isErr || time.Since(start) > time.Second {
		t.Fatalf("error %v after %s, want an answer at once: %s", isErr, time.Since(start), out)
	}
	open := s.openRequests(t)
	if len(open) != 1 || told != 1 {
		t.Fatalf("%d requests and %d messages for one task, want 1 and 1", len(open), told)
	}
	got := map[string]string{}
	for _, it := range open[0].Items {
		got[it.label()] = it.Tool
		if it.Root != (it.Tool == "exec") {
			t.Errorf("%s %s: root = %v", it.Tool, it.label(), it.Root)
		}
	}
	want := map[string]string{
		"add.openvpn-openssl del.openvpn-openssl":                                    "pkg_change",
		"network.gvpn network.gvpn.proto firewall.gvpn.input dhcp.guest.dhcp_option": "uci_apply",
		"/usr/bin/vpn.sh up": "exec", "/usr/bin/vpn.sh down": "exec", "cron.restart": "service_control",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("items %v\nwant  %v", got, want)
	}
	for _, line := range []string{"5 permission(s), 2 of them root calls", "3. uci_confirm: needs no permission", open[0].ID} {
		if !strings.Contains(out, line) {
			t.Errorf("answer lacks %q:\n%s", line, out)
		}
	}
	// The real calls find their items there, in whatever order: no second request, no longer list.
	callText(t, cs, "uci_apply", map[string]any{"changes": changes, "dry_run": true})
	callText(t, cs, "exec", map[string]any{"argv": []string{"/usr/bin/vpn.sh", "down"}, "timeout": 60})
	if after := s.openRequests(t); len(after) != 1 || after[0].Rev != 0 || told != 1 {
		t.Errorf("the real calls changed the request: %+v, %d messages", after, told)
	}
}

func TestRequestAccessSkipsWhatIsAlreadyAllowedAndGrantsNothing(t *testing.T) {
	s := testServer(t, boardPolicy())
	cs := connectClient(t, s, "c")
	board := map[string]any{"object": "system", "method": "board"}
	out, isErr := callText(t, cs, "request_access", map[string]any{"calls": []any{call("ubus_call", board)}, "wants": []string{"ubus_call system.board"}})
	if isErr || !strings.Contains(out, "Nothing to ask for") || len(s.openRequests(t)) != 0 {
		t.Errorf("allowed calls opened a request: %s", out)
	}
	out, _ = callText(t, cs, "request_access", map[string]any{"calls": []any{call("ubus_call", board), call("exec", argv("/bin/true"))}})
	if !strings.Contains(out, "1. ubus_call: already allowed") || !strings.Contains(out, "lists 1 permission(s)") {
		t.Errorf("want only the missing one asked for: %s", out)
	}
	if res, isErr := callText(t, cs, "exec", argv("/bin/true")); !isErr || !strings.Contains(res, "denied") {
		t.Errorf("asking must not grant: %s", res)
	}
}

// Each of these was, or could be, approved for nothing: the call then needed another card.
func TestRequestAccessRefusesTheWholeListWhenAnEntryCoversNoCall(t *testing.T) {
	s := testServer(t, boardPolicy()+"\nconfig rule\n\toption tool 'exec'\n\toption path 'reboot'\n\toption mode 'deny'\n")
	cs := connectClient(t, s, "c")
	good := call("service_control", map[string]any{"name": "cron", "action": "restart"})
	for name, in := range map[string]map[string]any{
		"nothing":                {},
		"unknown tool":           {"calls": []any{good, call("no_such", nil)}},
		"unknown field":          {"calls": []any{good, call("service_control", map[string]any{"name": "cron", "verb": "restart"})}},
		"missing field":          {"calls": []any{good, call("ubus_call", map[string]any{"object": "system"})}},
		"bad action":             {"calls": []any{good, call("pkg_change", map[string]any{"action": "remove"})}},
		"the deny floor":         {"calls": []any{good, call("exec", argv("openwrt-mcp", "allow", "c", "@all"))}},
		"a deny rule":            {"calls": []any{good, call("exec", argv("reboot"))}},
		"service, no action":     {"calls": []any{good}, "wants": []string{"service_control cron"}},
		"package, no action":     {"calls": []any{good}, "wants": []string{"pkg_change openvpn-openssl"}},
		"file by path":           {"calls": []any{good}, "wants": []string{"managed_file /usr/bin/x.sh"}},
		"exec by program":        {"calls": []any{good}, "wants": []string{"exec rm"}},
		"any exec":               {"calls": []any{good}, "wants": []string{"exec"}},
		"root by another tool":   {"calls": []any{good}, "wants": []string{"managed_file crontab.write"}},
		"root code option":       {"calls": []any{good}, "wants": []string{"uci_apply ttyd.x.command"}},
		"needs no grant":         {"calls": []any{good}, "wants": []string{"mfa_unlock"}},
		"markup":                 {"calls": []any{good}, "wants": []string{"uci_apply <b>x</b>"}},
		"quote":                  {"calls": []any{good}, "wants": []string{"uci_apply a'b"}},
		"escape":                 {"calls": []any{good}, "wants": []string{"uci_apply a\x1b[2Jb"}},
		"bidi":                   {"calls": []any{good}, "wants": []string{"uci_apply a\u202eb"}},
		"a root call too long":   {"calls": []any{good, call("exec", argv("sh", "-c", strings.Repeat("a", rootItemMax)))}},
		"more than a card holds": {"wants": make([]string, maxAccessWants+1)},
	} {
		if out, isErr := callText(t, cs, "request_access", in); !isErr {
			t.Errorf("%s was accepted: %s", name, out)
		}
		if open := s.openRequests(t); len(open) != 0 {
			t.Fatalf("%s: a refused list opened %+v", name, open)
		}
	}
}

// A list as long as the one that failed on 2026-12-10 (33 scopes, over 300 characters) is one item,
// and a section asked for by name brings its options.
func TestWantsTakeLongListsGlobsAndWholeSections(t *testing.T) {
	s := testServer(t, "")
	cs := connectClient(t, s, "c")
	long := "uci_apply"
	for i := range 60 {
		long += fmt.Sprintf(" network.gvpn_rule%d.lookup", i)
	}
	out, isErr := callText(t, cs, "request_access", map[string]any{"wants": []string{long, "uci_apply dhcp.guest", "uci_apply firewall.*gvpn*"}})
	if isErr {
		t.Fatal(out)
	}
	open := s.openRequests(t)
	if len(open) != 1 || len(open[0].Items) != 1 {
		t.Fatalf("want one request with one item, got %+v", open)
	}
	granted := open[0].Items[0].scopes()
	for sc, want := range map[string]bool{
		"network.gvpn_rule59.lookup": true, "dhcp.guest": true, "dhcp.guest.dhcp_option": true, "firewall.guest_gvpn.src": true,
		"dhcp.lan.start": false, "network.lan.ipaddr": false, "dhcp.guest.dhcpscript": false,
	} {
		if toolScopeCovered("uci_apply", granted, sc) != want {
			t.Errorf("%s covered = %v, want %v", sc, !want, want)
		}
	}
}

func TestRequestAccessHonoursTheSessionProfile(t *testing.T) {
	s := testServer(t, "")
	s.serverFor("c") // registers the tools
	ctx := withProfile(context.Background(), sessionProfile{ReadOnly: true})
	in := requestAccessIn{Calls: []wantedCall{{Tool: "exec", Arguments: argv("rm", "/x")}}}
	if out, _, err := s.requestAccess(ctx, "c", in, time.Now()); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("a read-only session asked for a root call: %q, %v", out, err)
	}
}

// ---- settling the client's own change

func TestConfirmingOnesOwnChangeNeedsNoGrant(t *testing.T) {
	s := testServer(t, "")
	own := func(token, client string) {
		s.mu.Lock()
		s.pending[token] = &pendingApply{Token: token, Client: client, Configs: []string{"network"}, What: "x", Dir: t.TempDir(), Deadline: time.Now().Add(time.Minute)}
		s.mu.Unlock()
	}
	own("mine", "c")
	own("theirs", "other")
	cs := connectClient(t, s, "c")
	if out, isErr := callText(t, cs, "uci_confirm", map[string]any{"token": "theirs"}); !isErr || !strings.Contains(out, "only that client can confirm") {
		t.Errorf("another client's change: %s", out)
	}
	if out, isErr := callText(t, cs, "uci_rollback", map[string]any{"token": "theirs"}); !isErr || !strings.Contains(out, "only that client can confirm") {
		t.Errorf("another client's change rolled back: %s", out)
	}
	if out, isErr := callText(t, cs, "uci_confirm", map[string]any{"token": "mine"}); isErr || !strings.Contains(out, "Confirmed") {
		t.Errorf("my change: %s", out)
	}
	// A token that has already rolled back is an answer, not a card.
	if out, isErr := callText(t, cs, "uci_confirm", map[string]any{"token": "mine"}); !isErr || !strings.Contains(out, "no pending apply") {
		t.Errorf("a settled token: %s", out)
	}
	if open := s.openRequests(t); len(open) != 0 {
		t.Errorf("confirming opened %+v", open)
	}
}

// approve_tools and mfa_tools are restrictions the owner chose; needing no grant does not lift them.
func TestConfirmStillObeysApproveAndSecondFactor(t *testing.T) {
	for _, opt := range []string{"approve_tools", "mfa_tools"} {
		s := testServer(t, policyFor("c", []string{"uci_confirm"}, "*")+"\tlist "+opt+" 'uci_confirm'\n")
		s.mu.Lock()
		s.pending["mine"] = &pendingApply{Token: "mine", Client: "c", Configs: []string{"network"}, Dir: t.TempDir(), Deadline: time.Now().Add(time.Minute)}
		s.mu.Unlock()
		if out, isErr := callText(t, connectClient(t, s, "c"), "uci_confirm", map[string]any{"token": "mine"}); !isErr {
			t.Errorf("%s on uci_confirm was skipped: %s", opt, out)
		}
		if _, err := os.Stat(s.configPath); err != nil {
			t.Fatal(err)
		}
	}
}
