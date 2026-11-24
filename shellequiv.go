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

// shellEquivalentNames reports what a policy block that grants tools on scopes lets its client
// run that amounts to a root shell: table entries for exec, and rootCodeScopes for the other
// tools. A scope is a glob over argv[0] (exec), object.method (ubus_call) or kind.action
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
