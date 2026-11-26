package main

import (
	"sort"
	"strings"
	"testing"
	"time"
)

// ROADMAP 3.7. The names below are the spec, written out here and not read from the table in
// shellequiv.go: the roadmap's list (sh, ash, busybox, env, nice, flock, find, awk, sed, xargs,
// tar, ssh, lua, ucode, apk, opkg, ubus) plus the BusyBox wrappers and shells of the same class.
var specShellEquivalent = []string{
	"sh", "ash", "bash", "dash", "busybox", "env", "nice", "flock", "timeout", "nohup", "setsid",
	"chroot", "su", "watch", "time", "start-stop-daemon", "taskset", "ionice", "chrt",
	"find", "awk", "sed", "xargs", "tar", "ssh", "dbclient",
	"lua", "ucode", "apk", "opkg", "ubus",
}

func execHits(scope string) []string { return shellEquivalentNames([]string{"exec"}, []string{scope}) }

func TestShellEquivalentProgramsArePinned(t *testing.T) {
	got := append([]string(nil), shellEquivalentPrograms...)
	want := append([]string(nil), specShellEquivalent...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the table and the spec differ (adding a program is a decision: update both)\n table %v\n spec  %v", got, want)
	}
}

// Every name is caught however it is written: bare, by absolute path, through a ".." path, or
// as a glob that can only mean that program.
func TestEveryShellEquivalentProgramIsCaughtInEveryForm(t *testing.T) {
	for _, n := range specShellEquivalent {
		for _, form := range []string{
			n, "/bin/" + n, "/usr/bin/" + n, "/sbin/" + n, "/usr/sbin/" + n, "/usr/bin/../bin/" + n, "./" + n, "/opt/tools/" + n,
			n + "*", "/bin/" + n + "*",
		} {
			if hit := execHits(form); !contains(hit, n) {
				t.Errorf("exec scope %q is a grant for %s but was reported as %v", form, n, hit)
			}
		}
	}
}

func TestOrdinaryProgramsAreNotShellEquivalent(t *testing.T) {
	for _, scope := range []string{
		"ping", "/bin/ping", "/usr/bin/ping", "ping6", "ls", "cat", "logger", "uci", "wg", "ip", "nft", "ifstatus", "df",
		"/usr/sbin/iwinfo", "traceroute", "nslookup", "ubusd", "shell", "bashful", "awkward", "sedan", "/usr/bin/findutils",
		"timeouts", "ssh-keygen", "apkg", "", "file.exec",
	} {
		if hit := execHits(scope); len(hit) != 0 {
			t.Errorf("exec scope %q was reported as shell-equivalent (%v)", scope, hit)
		}
	}
}

// A glob counts when it can match a listed program, because the policy engine would let it.
func TestGlobsThatCanReachAShellAreCaught(t *testing.T) {
	for scope, wantName := range map[string]string{
		"*":       "sh",
		"s*":      "sh",
		"?sh":     "ash",
		"b*":      "bash",
		"*sh":     "dash",
		"/bin/*":  "sh",
		"*/sh":    "sh",
		"/*/*/sh": "sh",
		"busy*":   "busybox",
		"/usr/*":  "find",
	} {
		if hit := execHits(scope); !contains(hit, wantName) {
			t.Errorf("exec scope %q can run %s but was reported as %v", scope, wantName, hit)
		}
	}
	for _, scope := range []string{"ping*", "/usr/bin/ping", "net*", "i[pf]", "z*"} {
		if hit := execHits(scope); len(hit) != 0 {
			t.Errorf("exec scope %q cannot reach a listed program but was reported as %v", scope, hit)
		}
	}
}

// Policy engine and check must agree: whatever the check calls safe, the engine must not let
// through as a listed program. Walks every listed name against every glob in the spec above.
func TestTheCheckAgreesWithThePolicyEngine(t *testing.T) {
	globs := []string{"*", "s*", "/bin/*", "ping", "/bin/sh", "b*", "*sh", "?sh", "/usr/bin/awk", "ping*", "x*"}
	for _, g := range globs {
		hit := execHits(g)
		for _, n := range specShellEquivalent {
			// What the engine would run for argv[0] n or /bin/n: both are the same program.
			engineAllows := matchAny([]string{g}, n) || matchAny([]string{g}, "/bin/"+n)
			if engineAllows && !contains(hit, n) {
				t.Errorf("glob %q lets argv[0] %s through the policy engine, but the check did not report it", g, n)
			}
		}
	}
}

// Only the tools that can run a program count: the same scope text on another tool is harmless.
func TestShellEquivalenceDependsOnTheToolGranted(t *testing.T) {
	if hit := shellEquivalentNames([]string{"net_diag", "logread", "service_control"}, []string{"sh", "*", "find"}); len(hit) != 0 {
		t.Errorf("tools that cannot run a program were reported: %v", hit)
	}
	for scope, want := range map[string]bool{
		"file.exec": true, "file.*": true, "*": true, "f*.e*": true, "fi?e.exec": true,
		"file.read": false, "network.interface.*": false, "system.board": false, "iwinfo.info": false, "uci.get": false,
	} {
		hit := shellEquivalentNames([]string{"ubus_call"}, []string{scope})
		if (len(hit) > 0) != want {
			t.Errorf("ubus_call on %q: reported %v, want shell-equivalent=%v", scope, hit, want)
		}
	}
	// A block that grants exec and ubus_call shares its scopes; both checks apply.
	hit := shellEquivalentNames([]string{"exec", "ubus_call"}, []string{"ping", "file.exec"})
	if len(hit) != 1 || hit[0] != "file.exec" {
		t.Errorf("exec+ubus_call on ping, file.exec: %v", hit)
	}
	// "*" in a hand-edited policy grants every tool.
	if hit := shellEquivalentNames([]string{"*"}, []string{"sh"}); !contains(hit, "sh") {
		t.Errorf("a wildcard tool list with scope sh: %v", hit)
	}
}

func TestDescribeShellEquivalentStaysShortForAWildcard(t *testing.T) {
	d := describeShellEquivalent(execHits("*"))
	if strings.Count(d, ",") > 6 || !strings.Contains(d, "more") {
		t.Errorf("a wildcard grant is described as %q: it should be cut to a few names and a count", d)
	}
	if d := describeShellEquivalent([]string{"sh", "find"}); d != "sh, find" {
		t.Errorf("two names: %q", d)
	}
}

func TestTakeFlagRemovesEveryCopyAndKeepsTheOrder(t *testing.T) {
	rest, found := takeFlag([]string{"allow", "--shell-equivalent", "c", "exec", "sh", "--shell-equivalent", "1h"}, "--shell-equivalent")
	if !found || strings.Join(rest, " ") != "allow c exec sh 1h" {
		t.Errorf("rest %v found %v", rest, found)
	}
	if rest, found := takeFlag([]string{"allow", "c"}, "--shell-equivalent"); found || len(rest) != 2 {
		t.Errorf("no flag present: %v %v", rest, found)
	}
}

func TestDenyShellExecIsAGateWhateverTheGrant(t *testing.T) {
	f := newFakeRouter(t)
	f.on("true", "ok")
	f.on("sh", "ran")
	run := func(extra string, argv ...any) (string, bool) {
		s := testServer(t, extra+policyFor("c", []string{"exec"}, "*"))
		return callText(t, connectClient(t, s, "c"), "exec", map[string]any{"argv": argv})
	}
	// Off by default: a grant for * runs a shell today.
	if out, isErr := run("", "sh", "-c", "true"); isErr || strings.Contains(out, "deny_shell_exec") {
		t.Errorf("off by default, got isErr=%v\n%s", isErr, out)
	}
	on := "config server\n\toption deny_shell_exec '1'\n"
	for _, argv := range [][]any{
		{"sh", "-c", "true"}, {"/bin/sh", "-c", "true"}, {"/usr/bin/../bin/ash"}, {"busybox", "ls"},
		{"env", "true"}, {"find", "/", "-exec", "true", "{}", ";"}, {"ubus", "call", "file", "exec"},
	} {
		out, isErr := run(on, argv...)
		if !isErr || !strings.Contains(out, "deny_shell_exec is on") || !strings.Contains(out, "POLICY_DENIED") {
			t.Errorf("%v: isErr=%v\n%s", argv, isErr, out)
		}
	}
	if out, isErr := run(on, "true"); isErr {
		t.Errorf("an ordinary program was refused: %s", out)
	}
	for _, name := range shellEquivalentPrograms {
		if shellGateRefusal(execIn{Argv: []string{"/x/" + name}}) == "" {
			t.Errorf("%s is in the table but the gate lets it through", name)
		}
	}
}

// A crontab write, procd's service.set/add and a managed path write run code of the caller's
// choosing as root, and LuCI's setPassword sets root's login password: the chat and LuCI-confirm
// gates must treat them as a root shell (audit 6.7; setPassword was confirmed on an OpenWrt 25.12 VM).
func TestRootCodeScopesOfOtherToolsAreShellEquivalent(t *testing.T) {
	for _, c := range []struct {
		tool, scope, want string
	}{
		{"ubus_call", "service.set", "service.set"}, {"ubus_call", "service.add", "service.add"},
		{"ubus_call", "service.*", "service.set"}, {"ubus_call", "s*", "service.set"},
		{"managed_file", "crontab.write", "crontab.write"}, {"managed_file", "crontab.restore", "crontab.restore"},
		{"managed_file", "crontab.*", "crontab.write"}, {"managed_file", "*", "crontab.write"},
		{"managed_file", "path.write", "path.write"}, {"managed_file", "*.write", "path.write"},
		{"ubus_call", "luci.setPassword", "luci.setPassword"}, {"ubus_call", "luci.*", "luci.setPassword"},
		{"ubus_call", "luci.set*", "luci.setPassword"}, {"ubus_call", "*", "luci.setPassword"},
	} {
		if hit := shellEquivalentNames([]string{c.tool}, []string{c.scope}); !contains(hit, c.want) {
			t.Errorf("%s on %q: reported %v, want %s", c.tool, c.scope, hit, c.want)
		}
	}
	for _, c := range []struct{ tool, scope string }{
		{"ubus_call", "service.list"}, {"managed_file", "crontab.read"}, {"managed_file", "dnsmasq.write"},
		{"managed_file", "*.read"}, {"managed_file", "hosts.*"}, {"service_control", "*"},
		{"ubus_call", "luci.getVersion"}, {"ubus_call", "luci-rpc.*"},
	} {
		if hit := shellEquivalentNames([]string{c.tool}, []string{c.scope}); len(hit) != 0 {
			t.Errorf("%s on %q cannot run code but was reported as %v", c.tool, c.scope, hit)
		}
	}
	// No preset reaches one of them: presets are granted without the confirmation.
	for name, blocks := range presets {
		for _, b := range blocks {
			if hit := shellEquivalentNames(b.tools, b.scopes); len(hit) != 0 {
				t.Errorf("preset %s block %v is shell-equivalent: %v", name, b.tools, hit)
			}
		}
	}
}

// UCI options that make root run a program the client names (audit 6.7, the deferred unit). The
// spec is written out here and checked against each package's init script or netifd handler on
// OpenWrt master and 24.10: ttyd's command line, pppd's connect/disconnect/pppd_options (run with
// sh), OpenVPN's script hooks (in its own config on 24.10, in a network interface on master),
// fw4's script include, dnsmasq's dhcpscript, odhcpd's leasetrigger, uhttpd's interpreter and
// handler prefixes, ddns's update_script (sourced) and ip_script (eval'd), watchcat's run_script.
var specRootCodeUCI = map[string][]string{
	"ttyd":     {"command"},
	"network":  {"pppd_options", "connect", "disconnect", "up", "down", "route_up", "route_pre_down", "ipchange", "client_connect", "client_disconnect", "client_crresponse", "learn_address", "auth_user_pass_verify", "tls_verify", "tls_crypt_v2_verify", "script_security", "config"},
	"openvpn":  {"up", "down", "route_up", "route_pre_down", "ipchange", "client_connect", "client_disconnect", "client_crresponse", "learn_address", "auth_user_pass_verify", "tls_verify", "tls_crypt_v2_verify", "script_security", "config"},
	"firewall": {"path"},
	"dhcp":     {"dhcpscript", "leasetrigger"},
	"uhttpd":   {"interpreter", "cgi_prefix", "lua_prefix", "lua_handler", "ucode_prefix"},
	"ddns":     {"update_script", "ip_script"},
	"watchcat": {"script"},
}

func TestRootCodeUCIOptionsArePinned(t *testing.T) {
	flat := func(m map[string][]string) string {
		var out []string
		for c, opts := range m {
			for _, o := range opts {
				out = append(out, c+"."+o)
			}
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	if got, want := flat(rootCodeUCI), flat(specRootCodeUCI); got != want {
		t.Errorf("the table and the spec differ (adding an option is a decision: update both)\n table %s\n spec  %s", got, want)
	}
}

// A grant that names a program-running option is a root shell; a broad glob is not, because it
// does not cover the option at all (TestARootCodeUCIOptionNeedsAGrantThatNamesIt).
func TestAUCIGrantThatNamesAProgramOptionIsShellEquivalent(t *testing.T) {
	for _, c := range []struct{ scope, want string }{
		{"ttyd.*.command", "ttyd.*.command"}, {"ttyd.cfg1.command", "ttyd.*.command"},
		{"ttyd.@ttyd[0].command", "ttyd.*.command"}, {"*.command", "ttyd.*.command"},
		{"dhcp.lan.dhcpscript", "dhcp.*.dhcpscript"}, {"dhcp.odhcpd.leasetrigger", "dhcp.*.leasetrigger"},
		{"*.leasetrigger", "dhcp.*.leasetrigger"}, {"firewall.*.path", "firewall.*.path"},
		{"network.wan.pppd_options", "network.*.pppd_options"}, {"net*.vpn.up", "network.*.up"},
		{"uhttpd.main.interpreter", "uhttpd.*.interpreter"}, {"ddns.*.ip_script", "ddns.*.ip_script"},
	} {
		if hit := shellEquivalentNames([]string{"uci_apply"}, []string{c.scope}); !contains(hit, c.want) {
			t.Errorf("uci_apply on %q: reported %v, want %s", c.scope, hit, c.want)
		}
	}
	for _, scope := range []string{
		"*", "dhcp.*", "ttyd.*", "ttyd.*.comm*", "ttyd.*.*", "*.*", "ttyd.cfg1", "ttyd.cfg1.port",
		"dhcp.lan.start", "firewall.*.name", "wireless.*.disabled", "system.*.command", "sqm.*.script",
	} {
		if hit := shellEquivalentNames([]string{"uci_apply"}, []string{scope}); len(hit) != 0 {
			t.Errorf("uci_apply on %q does not cover a program option but was reported as %v", scope, hit)
		}
	}
	// Reading the option runs nothing.
	if hit := shellEquivalentNames([]string{"uci_get"}, []string{"ttyd.*.command"}); len(hit) != 0 {
		t.Errorf("uci_get on a program option was reported as %v", hit)
	}
}

// A glob covers a program option only when it names it: `dhcp.*`, `*` and @operator's uci_apply
// '*' stopped silently granting the program root runs, and the grant that does name it is the one
// the shell gates see. Every other scope is matched as before.
func TestARootCodeUCIOptionNeedsAGrantThatNamesIt(t *testing.T) {
	covers := func(tool, glob, scope string) bool {
		cfg := &Config{Policies: []*Policy{{Client: "c", Tools: []string{tool}, Scopes: []string{glob}, MaxPerMin: 100, Enabled: true}}}
		ok, _ := cfg.Authorise("c", tool, []string{scope}, time.Now())
		return ok
	}
	for _, c := range []struct {
		glob, scope string
		want        bool
	}{
		{"*", "ttyd.cfg1.command", false}, {"ttyd.*", "ttyd.cfg1.command", false},
		{"ttyd.*.comm*", "ttyd.cfg1.command", false}, {"*.*", "ttyd.cfg1.command", false},
		{"dhcp.*", "dhcp.lan.dhcpscript", false}, {"dhcp.*", "dhcp.@dnsmasq[0].dhcpscript", false},
		{"ttyd.*.command", "ttyd.cfg1.command", true}, {"ttyd.cfg1.command", "ttyd.cfg1.command", true},
		{"*.command", "ttyd.cfg1.command", true}, {"dhcp.*.dhcpscript", "dhcp.@dnsmasq[0].dhcpscript", true},
		{"ttyd.cfg2.command", "ttyd.cfg1.command", false},
		// everything else as before
		{"*", "ttyd.cfg1.port", true}, {"dhcp.*", "dhcp.lan.start", true}, {"*", "ttyd.cfg1", true},
		{"*", "ttyd", true}, {"*", "system.@system[0].command", true},
	} {
		if got := covers("uci_apply", c.glob, c.scope); got != c.want {
			t.Errorf("uci_apply grant %q on %q: allowed=%v, want %v", c.glob, c.scope, got, c.want)
		}
	}
	if !covers("uci_get", "*", "ttyd.cfg1.command") {
		t.Error("a uci_get grant on '*' no longer reads a program option")
	}
	// The denial names the option and says what a grant for it is.
	cfg := &Config{Policies: []*Policy{{Client: "c", Tools: []string{"uci_apply"}, Scopes: []string{"*"}, MaxPerMin: 100, Enabled: true}}}
	_, why := cfg.Authorise("c", "uci_apply", []string{"ttyd.cfg1.command"}, time.Now())
	for _, w := range []string{"ttyd.cfg1.command", "--shell-equivalent", "names a program"} {
		if !strings.Contains(why, w) {
			t.Errorf("the denial does not mention %q:\n%s", w, why)
		}
	}
	// @operator keeps every ordinary write and loses the program options.
	blocks, _ := expandPreset("@operator")
	var pols []*Policy
	for _, b := range blocks {
		pols = append(pols, &Policy{Client: "c", Tools: b.tools, Scopes: b.scopes, MaxPerMin: 100, Enabled: true})
	}
	op := &Config{Policies: pols}
	if ok, _ := op.Authorise("c", "uci_apply", []string{"dhcp.lan.start"}, time.Now()); !ok {
		t.Error("@operator no longer covers an ordinary uci write")
	}
	if ok, _ := op.Authorise("c", "uci_apply", []string{"ttyd.cfg1.command"}, time.Now()); ok {
		t.Error("@operator covers ttyd's command, a root shell on a port")
	}
}
