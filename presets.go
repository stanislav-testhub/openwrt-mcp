package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Presets expand into several policy blocks, because a policy's scope globs apply to every
// tool it grants: ubus_call "*.status" and uci_get "*" must not share a scope list, or the
// first would inherit the second's breadth. Each block below is one scope namespace.

type presetPolicy struct {
	tools  []string
	scopes []string
	calls  []string // callLine of each exact call; a block has scopes or calls, not both
}

// readonlyUbus lists ubus methods that only read. It is an allow-list of object.method
// pairs, not "*.status"-style globs: a glob like "*.list" would match session.list, which
// returns the LuCI session ids that authenticate a browser.
var readonlyUbus = []string{
	"system.board", "system.info",
	"network.interface.dump", "network.interface.*.status", "network.device.status", "network.wireless.status",
	"iwinfo.devices", "iwinfo.info", "iwinfo.assoclist", "iwinfo.freqlist", "iwinfo.txpowerlist",
	"iwinfo.countrylist", "iwinfo.survey", "iwinfo.scan",
	"hostapd.*.get_clients", "hostapd.*.get_status",
	"luci-rpc.getDHCPLeases", "luci-rpc.getHostHints", "luci-rpc.getNetworkDevices",
	"luci-rpc.getWirelessDevices", "luci-rpc.getBoardJSON",
	"service.list", "rc.list", "dnsmasq.metrics", "uci.configs", "uci.changes", "log.read",
}

// netDiagRoutine is every net_diag action except throughput and bufferbloat (they load the link) and capture (it reads other
// people's traffic): those two need a grant that names them.
var netDiagRoutine = []string{"ping*", "traceroute*", "nslookup*", "route*", "rule*", "neigh*", "wifi_survey*", "traffic*", "usage*", "dns_path*", "path*"}

// routineUCI are the settings the everyday level may change: address reservations, radio tuning, the
// router's name and clock, roaming, shaping rates, and the probes that check a change. Options are named
// one by one where the config also holds something that matters (dnsmasq's servers, Wi-Fi keys, the
// script sqm runs).
var routineUCI = []string{
	"dhcp.+", "dhcp.*.name", "dhcp.*.ip", "dhcp.*.mac", "dhcp.*.hostid", "dhcp.*.duid", "dhcp.*.leasetime", "dhcp.*.tag",
	"wireless.*.disabled", "wireless.*.channel", "wireless.*.htmode", "wireless.*.txpower",
	"system.*.hostname", "system.*.description", "system.*.notes", "system.*.zonename", "system.*.timezone",
	"usteer.*",
	"sqm.*.enabled", "sqm.*.download", "sqm.*.upload",
	"probe.ping.*", "probe.resolve.*",
}

// startingPreset is what a client gets when it is connected, until the owner chooses otherwise.
const startingPreset = "routine"

// grantStarting gives a client that has no policy at all the starting preset, without an end date. A
// client the owner has granted anything, even something expired, is left as it is.
func grantStarting(configPath, client string) (bool, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(cfg.Policies, func(p *Policy) bool { return p.Client == client }) {
		return false, nil
	}
	return true, appendPolicies(configPath, client, presets[startingPreset], "never")
}

var presets = map[string][]presetPolicy{
	// Reads everything useful, changes nothing. uci_get '*' includes secrets (Wi-Fi keys), as
	// any config read on OpenWrt does.
	"readonly": {
		{tools: []string{"system_status", "logread", "network_clients", "firewall_show", "service_list",
			"pkg_query", "pkg_config_diff", "wg_list_clients", "uci_get"}, scopes: []string{"*"}},
		{tools: []string{"ubus_call"}, scopes: readonlyUbus},
		{tools: []string{"net_diag"}, scopes: netDiagRoutine},
		{tools: []string{"sysupgrade"}, scopes: []string{"list", "test", "check", "plan"}},
	},
	// readonly plus small changes that are easy to undo: what a newly connected client starts with
	// (grantStarting). An allow-list, so a config or an option nobody thought of asks first. Left out on
	// purpose, and so asked for: anything that opens the network or changes who gets in (firewall, network,
	// Wi-Fi keys and names, SSH, VPN), DNS and DHCP server settings, software, and every root shell.
	"routine": {
		{tools: []string{"system_status", "logread", "network_clients", "firewall_show", "service_list",
			"pkg_query", "pkg_config_diff", "wg_list_clients", "uci_get", "uci_confirm", "uci_rollback"}, scopes: []string{"*"}},
		{tools: []string{"uci_apply"}, scopes: routineUCI},
		// restart and reload only: start and enable can open a port, stop and disable can close the house.
		{tools: []string{"service_control"}, scopes: append([]string{"*.restart", "*.reload"}, routineVerbScopes()...)},
		{tools: []string{"client_access"}, scopes: []string{"client.*"}},
		{tools: []string{"ubus_call"}, scopes: readonlyUbus},
		{tools: []string{"net_diag"}, scopes: netDiagRoutine},
		{tools: []string{"sysupgrade"}, scopes: []string{"list", "test", "check", "plan"}},
	},
	// readonly plus every change that is simulated, rollback-armed, or narrowly reversible.
	// Not included: exec, and ubus_call beyond the read list -- both bypass the safety rails.
	"operator": {
		// service_control gets its own block: the standard actions plus the routine add-on verbs. A
		// disruptive verb (adblock.suspend, mwan3.ifdown) is not listed, so it needs a named grant.
		{tools: []string{"service_control"}, scopes: append([]string{"*.start", "*.stop", "*.restart", "*.reload", "*.enable", "*.disable"}, routineVerbScopes()...)},
		{tools: []string{"system_status", "logread", "network_clients", "firewall_show", "service_list",
			"pkg_query", "pkg_config_diff", "wg_list_clients", "uci_get",
			"uci_apply", "uci_confirm", "uci_rollback", "pkg_change",
			"pkg_config_resolve", "wg_new_client", "wg_remove_client"}, scopes: []string{"*"}},
		// client.* is block, schedule and allow; kick.<mac> (disconnecting a Wi-Fi client) is a named grant.
		{tools: []string{"client_access"}, scopes: []string{"client.*"}},
		{tools: []string{"ubus_call"}, scopes: readonlyUbus},
		{tools: []string{"net_diag"}, scopes: netDiagRoutine},
		{tools: []string{"sysupgrade"}, scopes: []string{"list", "test", "check", "plan", "backup"}},
	},
}

// expandPreset returns the policy blocks for "@name", or nil if tools is not a preset.
func expandPreset(tools string) ([]presetPolicy, error) {
	if !strings.HasPrefix(tools, "@") {
		return nil, nil
	}
	p, ok := presets[strings.TrimPrefix(tools, "@")]
	if !ok {
		return nil, fmt.Errorf("unknown preset %q (have @readonly, @routine, @operator)", tools)
	}
	return p, nil
}

func validTool(t string) bool { return contains(allToolNames, t) }

// removePolicies deletes every `config policy` block for client from the UCI file and
// returns how many went. Everything else -- comments, the server section, other clients --
// is copied through byte for byte.
func removePolicies(configPath, client string) (int, error) {
	return removePoliciesWhere(configPath, func(s uciSection) bool { return s.Options["client"] == client })
}

// removeExpired deletes every grant that expired before cutoff and that match accepts. A block
// that does not parse is left alone: LoadConfig reports it, and revoke removes it.
func removeExpired(configPath string, cutoff time.Time, match func(*Policy) bool) (int, error) {
	n, err := removePoliciesWhere(configPath, func(s uciSection) bool {
		p, err := policyFromSection(s)
		return err == nil && !p.Expires.IsZero() && p.Expires.Before(cutoff) && match(p)
	})
	if os.IsNotExist(err) {
		return 0, nil // no config file: nothing was ever granted
	}
	return n, err
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// removePoliciesWhere deletes every `config policy` block that drop matches, in the same way.
func removePoliciesWhere(configPath string, drop func(uciSection) bool) (int, error) {
	return rewritePolicyBlocks(configPath, func(s uciSection, _ []string) ([]string, bool) {
		return nil, drop(s)
	})
}

// removeToolsFromPolicies takes the named tools out of every block of one client, with any
// mfa_tools or approve_tools entry naming them, keeping each block's scopes, expiry and enabled
// flag, and drops a block that is left with no tool. It returns
// how many tools were removed.
func removeToolsFromPolicies(configPath, client string, tools []string) (int, error) {
	removed := 0
	_, err := rewritePolicyBlocks(configPath, func(s uciSection, lines []string) ([]string, bool) {
		if s.Options["client"] != client {
			return nil, false
		}
		var gone []string
		for _, t := range s.Lists["tools"] {
			if slices.Contains(tools, t) {
				gone = append(gone, t)
			}
		}
		if len(gone) == 0 {
			return nil, false
		}
		removed += len(gone)
		if len(gone) == len(s.Lists["tools"]) {
			return nil, true
		}
		var kept []string
		for _, l := range lines {
			// mfa_tools and approve_tools may only name granted tools: one left naming a removed
			// tool would make the whole file fail to load (audit 6.7).
			if f, ok := splitUCI(l); ok && len(f) > 2 && f[0] == "list" && (f[1] == "tools" || f[1] == "mfa_tools" || f[1] == "approve_tools") && slices.Contains(gone, f[2]) {
				continue
			}
			kept = append(kept, l)
		}
		return kept, true
	})
	return removed, err
}

// rewritePolicyBlocks hands every `config policy` block to edit with its lines. edit returns the
// lines to write in its place (none drops the block) and whether it changed anything. Everything
// else, comments and other sections included, is copied through byte for byte, and the file is
// replaced only when some block changed. It returns the number of blocks changed.
func rewritePolicyBlocks(configPath string, edit func(uciSection, []string) ([]string, bool)) (int, error) {
	f, err := os.Open(configPath)
	if err != nil {
		return 0, err
	}
	var blocks [][]string
	var cur []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "config ") && cur != nil {
			blocks = append(blocks, cur)
			cur = nil
		}
		cur = append(cur, line)
	}
	f.Close()
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if cur != nil {
		blocks = append(blocks, cur)
	}
	var out []string
	n := 0
	for _, b := range blocks {
		secs := parseUCI(bufio.NewScanner(strings.NewReader(strings.Join(b, "\n"))))
		if len(secs) == 1 && secs[0].Type == "policy" {
			if lines, changed := edit(secs[0], b); changed {
				n++
				out = append(out, lines...)
				continue
			}
		}
		out = append(out, b...)
	}
	if n == 0 {
		return 0, nil
	}
	tmp := configPath + ".tmp"
	if err := writeSynced(tmp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		return 0, err
	}
	// Never turn a file that loads into one that does not: the daemon would then grant nothing,
	// and the operator's change would look applied while it broke every grant.
	if _, oldErr := LoadConfig(configPath); oldErr == nil {
		if _, newErr := LoadConfig(tmp); newErr != nil {
			os.Remove(tmp)
			return 0, fmt.Errorf("not written: the result would not load: %w", newErr)
		}
	}
	return n, os.Rename(tmp, configPath)
}

// ---------------------------------------------------------------- authorize-key

// The comment may hold anything printable: no control character (a bare CR or NUL) can ride
// into a file whose lines other tools split in their own ways.
var reSSHKey = lazyRegexp(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]{40,}( [^\x00-\x1f\x7f]*)?$`)

// authorizedKeyLine binds a public key to one MCP client: dropbear runs the stdio bridge for
// that key and nothing else -- no shell, no port forwarding, no pty.
func authorizedKeyLine(client, key string) (string, error) {
	key = strings.TrimSpace(key)
	if !reSSHKey.MatchString(key) {
		return "", fmt.Errorf("not an ssh public key line (want 'ssh-ed25519 AAAA... comment')")
	}
	if !reClientName.MatchString(client) {
		return "", fmt.Errorf("bad client name %q", client)
	}
	return fmt.Sprintf(`command="/usr/bin/openwrt-mcp stdio --client %s",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty %s`,
		client, key), nil
}

func authorizeKey(path, client, key string) (string, error) {
	line, err := authorizedKeyLine(client, key)
	if err != nil {
		return "", err
	}
	blob := strings.Fields(strings.TrimSpace(key))[1]
	existing, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(existing), "\n") {
		if strings.Contains(l, blob) {
			return "", fmt.Errorf("that key is already in %s -- a key can be either a root login or an MCP key, "+
				"not both; generate a dedicated one (ssh-keygen -t ed25519 -f openwrt_mcp)", path)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	prefix := ""
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
		prefix = "\n"
	}
	_, err = f.WriteString(prefix + line + "\n")
	return line, err
}
