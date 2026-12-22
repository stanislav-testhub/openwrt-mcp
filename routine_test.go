package main

import (
	"strings"
	"testing"
	"time"
)

// The everyday level: small changes run without a card, anything that opens the network, changes who
// gets in, installs software or runs a program still asks. Both lists are written from
// docs/luci-approvals.md, not from the preset table.

func routineConfig(t *testing.T) *Config {
	t.Helper()
	blocks, err := expandPreset("@routine")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/openwrt-mcp"
	if err := appendPolicies(path, "c", blocks, "never"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRoutineAllowsSmallChanges(t *testing.T) {
	cfg := routineConfig(t)
	for _, c := range []struct {
		what, tool, scopes string
	}{
		{"read a config", "uci_get", "network"},
		{"a new static lease, checked with probes", "uci_apply", "dhcp.printer dhcp.printer.name dhcp.printer.mac dhcp.printer.ip dhcp.printer.leasetime probe.ping.192.0.2.5 probe.resolve.example.org"},
		{"an anonymous lease", "uci_apply", "dhcp.@host[2].mac"},
		{"remove a lease", "uci_apply", "dhcp.@host[2]"},
		{"a radio off", "uci_apply", "wireless.radio1.disabled"},
		{"a channel", "uci_apply", "wireless.radio0.channel wireless.radio0.htmode wireless.radio0.txpower"},
		{"the host name", "uci_apply", "system.@system[0].hostname"},
		{"roaming", "uci_apply", "usteer.@usteer[0].signal_diff_threshold"},
		{"shaping", "uci_apply", "sqm.wan.download"},
		{"keep a change", "uci_confirm", ""},
		{"undo a change", "uci_rollback", ""},
		{"restart", "service_control", "dnsmasq.restart"},
		{"reload", "service_control", "firewall.reload"},
		{"refresh a list", "service_control", "adblock.refresh"},
		{"block one device", "client_access", "client.02:00:00:00:00:01"},
		{"ping", "net_diag", "ping.192.0.2.1"},
	} {
		if ok, why := cfg.Authorise("c", c.tool, strings.Fields(c.scopes), time.Now()); !ok {
			t.Errorf("%s asks: %s", c.what, why)
		}
	}
}

func TestRoutineStillAsksForWhatMatters(t *testing.T) {
	cfg := routineConfig(t)
	for _, c := range []struct {
		what, tool, scopes string
	}{
		{"a port forward", "uci_apply", "firewall.fwd"},
		{"a firewall option", "uci_apply", "firewall.@zone[1].input"},
		{"an interface", "uci_apply", "network.lan.ipaddr"},
		{"the Wi-Fi password", "uci_apply", "wireless.default_radio0.key"},
		{"Wi-Fi encryption", "uci_apply", "wireless.default_radio0.encryption"},
		{"the network name", "uci_apply", "wireless.default_radio0.ssid"},
		{"which network Wi-Fi leads to", "uci_apply", "wireless.default_radio0.network"},
		{"a new Wi-Fi network", "uci_apply", "wireless.extra"},
		{"the DNS server everyone uses", "uci_apply", "dhcp.@dnsmasq[0].server"},
		{"a DNS answer for a domain", "uci_apply", "dhcp.@dnsmasq[0].address"},
		{"what DHCP hands out", "uci_apply", "dhcp.lan.dhcp_option"},
		{"switching DHCP off", "uci_apply", "dhcp.lan.ignore"},
		{"a script dnsmasq runs", "uci_apply", "dhcp.@dnsmasq[0].dhcpscript"},
		{"a whole old config", "uci_apply", "dhcp"},
		{"SSH", "uci_apply", "dropbear.@dropbear[0].PasswordAuth"},
		{"the web server", "uci_apply", "uhttpd.main.listen_http"},
		{"a statistics plugin that runs a program", "uci_apply", "luci_statistics.x.cmdline"},
		{"the sqm script", "uci_apply", "sqm.wan.script"},
		{"a config nobody thought of", "uci_apply", "brandnew.main.enabled"},
		{"one sensitive change among small ones", "uci_apply", "dhcp.printer.ip firewall.fwd"},
		{"stop a service", "service_control", "dnsmasq.stop"},
		{"enable a service", "service_control", "ttyd.enable"},
		{"start a service", "service_control", "ttyd.start"},
		{"stop filtering", "service_control", "adblock.suspend"},
		{"disconnect a device", "client_access", "kick.02:00:00:00:00:01"},
		{"install", "pkg_change", "add.curl"},
		{"take new defaults", "pkg_config_resolve", "/etc/config/dhcp"},
		{"a VPN key", "wg_new_client", "wireguard.wg0"},
		{"a backup with every password", "sysupgrade", "backup"},
		{"a crontab", "managed_file", "crontab.write"},
		{"a command", "exec", "ls"},
		{"a raw ubus write", "ubus_call", "network.reload"},
		{"load the link", "net_diag", "throughput.192.0.2.1"},
	} {
		if ok, _ := cfg.Authorise("c", c.tool, strings.Fields(c.scopes), time.Now()); ok {
			t.Errorf("%s runs without asking", c.what)
		}
	}
	for _, p := range cfg.Policies {
		if hit := p.shellEquivalent(); len(hit) > 0 {
			t.Errorf("the everyday level holds a root shell: %v", hit)
		}
	}
}

// What a mixed change lacks is only its sensitive part, so the card names that and nothing else.
func TestRoutineAsksOnlyForTheSensitivePart(t *testing.T) {
	_, _, missing := routineConfig(t).authorise("c", "uci_apply", []string{"dhcp.printer.ip", "firewall.fwd"}, time.Now())
	if missing != "firewall.fwd" {
		t.Errorf("the request asks for %q, want firewall.fwd alone", missing)
	}
}

// `.+` is a section itself, and only for uci_apply: not its options, not another config.
func TestSectionGlob(t *testing.T) {
	for _, c := range []struct {
		tool, glob, scope string
		want              bool
	}{
		{"uci_apply", "dhcp.+", "dhcp.printer", true},
		{"uci_apply", "dhcp.+", "dhcp.@host[2]", true},
		{"uci_apply", "dhcp.+", "dhcp.printer.ip", false},
		{"uci_apply", "dhcp.+", "dhcp", false},
		{"uci_apply", "dhcp.+", "dhcpx.printer", false},
		{"uci_apply", "dhcp.+", "dhcp.@dnsmasq[0].dhcpscript", false},
		{"uci_get", "dhcp.+", "dhcp.printer", false},
		{"uci_apply", "dhcp.*", "dhcp.printer", true},
	} {
		if got := toolScopeCovered(c.tool, []string{c.glob}, c.scope); got != c.want {
			t.Errorf("%s: %s covers %s = %v, want %v", c.tool, c.glob, c.scope, got, c.want)
		}
	}
}

func TestStartingGrantIsGivenOnceAndNeverOverridesTheOwner(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/openwrt-mcp"
	load := func() *Config {
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	given, err := grantStarting(path, "new")
	if err != nil || !given {
		t.Fatalf("a new client got nothing: %v %v", given, err)
	}
	n := len(load().Policies)
	if ok, _ := load().Authorise("new", "uci_apply", []string{"wireless.radio0.channel"}, time.Now().AddDate(5, 0, 0)); !ok {
		t.Error("the starting access is missing or runs out")
	}
	if given, _ = grantStarting(path, "new"); given || len(load().Policies) != n {
		t.Error("a second pairing added the grants again")
	}
	// A client the owner already limited keeps exactly that, an expired or disabled block included.
	if err := appendPolicy(path, "limited", "logread", "*", "1ns"); err != nil {
		t.Fatal(err)
	}
	if given, _ = grantStarting(path, "limited"); given {
		t.Error("pairing widened a client that already had a policy")
	}
}

// A client set up as read-only must not start with the everyday level.
func TestConnectReadOnlyPlanGrantsReadingOnly(t *testing.T) {
	fakeTool(t, "keygen")
	t.Setenv("OPENWRT_FAKE_LOG", t.TempDir()+"/keygen.log")
	p := testParams()
	p.Key = "~/.ssh/openwrt_mcp"
	p.Session = []string{"--read-only"}
	out := connectOK(t, testEnv(t, "linux"), p, false, false)
	for _, want := range []string{"' --no-grant", "openwrt-mcp allow claude-code @readonly never"} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan lacks %q:\n%s", want, out)
		}
	}
}
