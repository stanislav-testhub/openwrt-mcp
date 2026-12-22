package main

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// The exec scope is argv[0] taken literally, so a grant for `find` or `awk` looks harmless
// and is a root shell: both run other programs. These are the programs for which that holds.
// Judging them by base name catches `/usr/bin/../bin/sh` and a glob such as `/bin/*` too
// (CVE-2025-11490: a blocklist of command names was bypassed by an absolute path).
//
// The list is pinned by TestShellEquivalentProgramsArePinned; adding a name is a decision
// that test makes you write down. Grants that write files (wget, cp, dd) are the same class
// of risk by a different route and are not covered here.
var shellEquivalentPrograms = []string{
	// shells and wrappers that run another program
	"sh", "ash", "bash", "dash", "busybox", "env", "nice", "flock", "timeout", "nohup", "setsid",
	"chroot", "su", "watch", "time", "start-stop-daemon", "taskset", "ionice", "chrt",
	// commands that run commands
	"find", "awk", "sed", "xargs", "tar", "ssh", "dbclient",
	// interpreters
	"lua", "ucode",
	// package managers run package scripts as root
	"apk", "opkg",
	// `ubus call file exec` runs a program wherever the ACL allows it
	"ubus",
}

// ubusExecScope is the ubus_call scope that runs a program.
const ubusExecScope = "file.exec"

// rootCodeScopes are the scopes of other tools that run code of the caller's choosing as root:
// `ubus call file exec`, procd's service.set/service.add (an instance is any command line), a
// crontab write, and a managed_file path write (an owner-listed path can be a hotplug or init
// script); and LuCI's setPassword, which sets root's login password. A grant covering one is a
// root shell by another route (audit 6.7, shellequiv; setPassword confirmed on a 25.12 VM).
var rootCodeScopes = map[string][]string{
	"ubus_call":    {ubusExecScope, "service.set", "service.add", "luci.setPassword"},
	"managed_file": {"crontab.write", "crontab.restore", "path.write", "path.restore"},
}

// rootCodeUCI lists, per UCI config, the options that name a program root runs: ttyd's command
// line (a shell on a port when it is /bin/sh), pppd's connect/disconnect/pppd_options (run with
// sh), OpenVPN's script hooks (in its own config on 24.10, in a network interface since the netifd
// handler), fw4's script include, dnsmasq's dhcpscript, odhcpd's leasetrigger, uhttpd's
// interpreter and handler prefixes, ddns's update_script (sourced) and ip_script (eval'd), and
// watchcat's run_script. Each was read in the package's init script or netifd handler (audit 6.7).
//
// Such an option is covered only by a grant whose last part names it (`ttyd.*.command`, not
// `ttyd.*` or `*`, see uciScopeCovered), and that grant is a root shell. Pinned by
// TestRootCodeUCIOptionsArePinned. Like the program list it is a floor: an add-on not listed here,
// or a file the option points to that someone else can write, is not caught.
var rootCodeUCI = map[string][]string{
	"ttyd": {"command"},
	"network": {"pppd_options", "connect", "disconnect", "up", "down", "route_up", "route_pre_down", "ipchange",
		"client_connect", "client_disconnect", "client_crresponse", "learn_address", "auth_user_pass_verify",
		"tls_verify", "tls_crypt_v2_verify", "script_security", "config"},
	"openvpn": {"up", "down", "route_up", "route_pre_down", "ipchange", "client_connect", "client_disconnect",
		"client_crresponse", "learn_address", "auth_user_pass_verify", "tls_verify", "tls_crypt_v2_verify",
		"script_security", "config"},
	"firewall": {"path"},
	"dhcp":     {"dhcpscript", "leasetrigger"},
	"uhttpd":   {"interpreter", "cgi_prefix", "lua_prefix", "lua_handler", "ucode_prefix"},
	"ddns":     {"update_script", "ip_script"},
	"watchcat": {"script"},
}

// uciRootCodeOption reports whether a uci_apply scope ("ttyd.cfg1.command") sets an option in
// rootCodeUCI, and returns that option.
func uciRootCodeOption(scope string) (string, bool) {
	parts := strings.Split(scope, ".")
	if len(parts) != 3 {
		return "", false
	}
	return parts[2], contains(rootCodeUCI[parts[0]], parts[2])
}

// uciScopeCovered is matchAny for a uci_apply scope: a program option is covered only by a glob
// that matches it and names the option literally as its last part.
func uciScopeCovered(globs []string, scope string) bool {
	opt, ok := uciRootCodeOption(scope)
	if !ok {
		return matchAny(globs, scope) || coversSection(globs, scope)
	}
	for _, g := range globs {
		if i := strings.LastIndexByte(g, '.'); i >= 0 && g[i+1:] == opt && matchAny([]string{g}, scope) {
			return true
		}
	}
	return false
}

// coversSection reports whether a glob "<config>.+" covers scope: a section of that config itself (create
// or remove it), never an option in it. `*` also matches dots, so it cannot say this.
func coversSection(globs []string, scope string) bool {
	config, section, ok := strings.Cut(scope, ".")
	return ok && section != "" && !strings.Contains(section, ".") && contains(globs, config+".+")
}

// toolScopeCovered is the coverage rule for one tool's scope: uciScopeCovered for uci_apply,
// matchAny for everything else.
func toolScopeCovered(tool string, globs []string, scope string) bool {
	if tool == "uci_apply" {
		return uciScopeCovered(globs, scope)
	}
	return matchAny(globs, scope)
}

// globNamesUCIOption reports whether a uci_apply glob covers option opt of some section of
// config: its last part is opt, and the rest can match "<config>.<section>".
func globNamesUCIOption(g, config, opt string) bool {
	i := strings.LastIndexByte(g, '.')
	if i < 0 || g[i+1:] != opt {
		return false
	}
	return globCanMatchSectionOf(g[:i], config+".")
}

// globCanMatchSectionOf reports whether glob p matches some "<prefix><section>" with a non-empty
// section. Only '*' and '?' are wildcards (literalBrackets), and section names hold no '/'.
func globCanMatchSectionOf(p, prefix string) bool {
	var f func(i, j int) bool
	f = func(i, j int) bool {
		if j == len(prefix) {
			return i < len(p) // any non-empty remainder of the glob matches some section
		}
		if i == len(p) {
			return false
		}
		switch p[i] {
		case '*':
			return f(i+1, j) || f(i, j+1)
		case '?':
			return f(i+1, j+1)
		}
		return p[i] == prefix[j] && f(i+1, j+1)
	}
	return f(0, 0)
}

// shellEquivalentNames reports what a policy block that grants tools on scopes lets its client
// run that amounts to a root shell: table entries for exec, rootCodeScopes for ubus_call and
// managed_file, and the rootCodeUCI options a uci_apply glob names. A scope is a glob over argv[0] (exec), object.method (ubus_call) or kind.action
// (managed_file); a glob that can match a listed name counts, so `*`, `s*` and `/bin/*` are
// caught along with `sh`.
func shellEquivalentNames(tools, scopes []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	grants := func(tool string) bool { return contains(tools, tool) || contains(tools, "*") }
	if grants("exec") {
		for _, g := range scopes {
			base := path.Base(g)
			for _, n := range shellEquivalentPrograms {
				if matchAny([]string{base}, n) {
					add(n)
				}
			}
		}
	}
	for _, tool := range []string{"ubus_call", "managed_file"} { // fixed order: the names are shown
		if !grants(tool) {
			continue
		}
		for _, g := range scopes {
			for _, sc := range rootCodeScopes[tool] {
				if matchAny([]string{g}, sc) {
					add(sc)
				}
			}
		}
	}
	if grants("uci_apply") {
		for _, g := range scopes {
			for _, config := range sortedKeys(rootCodeUCI) {
				for _, opt := range rootCodeUCI[config] {
					if globNamesUCIOption(g, config, opt) {
						add(config + ".*." + opt)
					}
				}
			}
		}
	}
	return out
}

// describeShellEquivalent is names for a message: a grant on `*` matches every table entry.
func describeShellEquivalent(names []string) string {
	if len(names) > 6 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:6], ", "), len(names)-6)
	}
	return strings.Join(names, ", ")
}

// shellEquivalent lists what this policy lets its client run that amounts to a root shell.
func (p *Policy) shellEquivalent() []string { return shellEquivalentNames(p.Tools, p.Scopes) }

// takeFlag removes every occurrence of flag from args and reports whether there was one.
func takeFlag(args []string, flag string) ([]string, bool) {
	var rest []string
	found := false
	for _, a := range args {
		if a == flag {
			found = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, found
}

// shellGateRefusal is the deny floor's optional half (`option deny_shell_exec '1'`): the owner
// who wants the 3.7 warning to be a gate gets exec refused for every program in the table, by
// base name, whatever the grant says. Off by default because a grant that names `sh` is legal
// today. It judges argv[0] as written (a link under another name is not followed: on OpenWrt
// every applet is a link to busybox, so following them would refuse `ls`), so it narrows what a
// careless grant can do and is not a boundary against a client that already holds a shell.
func shellGateRefusal(in any) string {
	e, ok := in.(execIn)
	if !ok || len(e.Argv) == 0 {
		return ""
	}
	base := path.Base(path.Clean(filepath.ToSlash(e.Argv[0])))
	if contains(shellEquivalentPrograms, base) {
		return floorRefuse(fmt.Sprintf("exec of %q is a root shell and deny_shell_exec is on", base))
	}
	return ""
}
