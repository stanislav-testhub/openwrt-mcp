package main

import (
	"fmt"
	"strings"
	"testing"
)

// ROADMAP 9.1, L4: add-ons keep credentials in options whose names do not say so (a proxy link,
// a node's uuid, a subscription address) or inside a URL. Every value below that is a secret
// contains CANARY; every value that must survive does not. The option names were read from each
// project's own sources (passwall and passwall2 subscribe.lua, homeproxy
// update_subscriptions.uc, OpenClash config-subscribe-edit.lua, podkop's script).

var secretLines = []string{
	"podkop.main.proxy_string='vless://CANARY@example.com:443?sni=a'",
	"podkop.main.urltest_proxy_links='ss://CANARY1@example.com:1' 'trojan://CANARY2@example.com:2'",
	"podkop.main.selector_proxy_links='hy2://CANARY@example.com:3'",
	"podkop.main.urltest_fallback_links='tuic://CANARY@example.com:4'",
	"podkop.main.outbound_json='{\"uuid\":\"CANARY\"}'",
	"podkop.main.subscription_url='https://example.com/sub/CANARY'",
	"netbird.wt0.setup_key='CANARY'",
	"tailscale.settings.authkey='CANARY'",
	"tailscale.settings.auth_key='CANARY'",
	"passwall.n1.uuid='CANARY'",
	"passwall.@subscribe_list[0].url='https://example.com/s/CANARY'",
	"passwall.n1.hysteria_obfs='CANARY'",
	"passwall.n1.quic_key='CANARY'",
	"passwall.n1.reality_shortId='CANARY'",
	"passwall2.n1.uuid='CANARY'",
	"homeproxy.n.uuid='CANARY'",
	"homeproxy.subscription.subscription_url='https://example.com/s/CANARY'",
	"homeproxy.n.hysteria_auth_payload='CANARY'",
	"homeproxy.n.tls_reality_short_id='CANARY'",
	"openclash.@config_subscribe[0].address='https://example.com/s/CANARY'",
	"openclash.s.uuid='CANARY'",
	"openclash.s.auth_pass='CANARY'",
	"nikki.subscription.url='https://example.com/s/CANARY'",
	"ddns.a.update_url='http://example.com/update.php?CANARY'",
}

// URLs carry their own secrets whatever the option is called.
var urlSecretLines = []string{
	"x.a.endpoint='http://user:CANARY@example.com/u'",
	"x.a.endpoint='https://CANARY@example.com/repo'",
	"x.a.endpoint='socks5://user:CANARY@192.168.1.2:1080'",
	"x.a.endpoint='https://example.com/u?domain=a&token=CANARY'",
	"x.a.endpoint='https://example.com/u?key=CANARY&x=1'",
	"x.a.endpoint='https://example.com/u?api_key=CANARY'",
	"x.a.note='node vmess://CANARY is down'",
}

var plainLines = []string{
	"fstab.@mount[0].uuid='0b1f6a2e-1111-2222-3333-444455556666'",
	"network.lan.ipaddr='192.168.1.1'",
	"openclash.@config_overwrite[0].url='https://raw.githubusercontent.com/a/b'",
	"passwall.@global_rules[0].geoip_url='https://github.com/a/releases/download/geoip.dat'",
	"adblock.global.adb_feed='https://example.com/list.txt?format=hosts&v=2'",
	"ddns.a.lookup_host='host.example.com'",
	"x.a.endpoint='http://[USERNAME]:[PASSWORD]@example.com/u?token=[PASSWORD]'",
	"x.a.endpoint='wss://example.com/socket'",
	"x.a.endpoint='ssh://git@example.com/repo'",
	"x.a.mail='admin@example.com'",
}

func TestAddonSecretsAreMasked(t *testing.T) {
	for _, l := range append(append([]string{}, secretLines...), urlSecretLines...) {
		got := maskForTool("uci_get", nil, l, nil, true)
		if strings.Contains(got, "CANARY") || !strings.Contains(got, redacted) {
			t.Errorf("leaked: %s\n   got: %s", l, got)
		}
		if name, _, _ := strings.Cut(l, "="); !strings.HasPrefix(got, name+"=") {
			t.Errorf("the option name was lost: %s", got)
		}
	}
	for _, l := range plainLines {
		if got := maskForTool("uci_get", nil, l, nil, true); got != l {
			t.Errorf("over-masked: %s\n        got: %s", l, got)
		}
	}
}

// The same option name is a secret in one config and not in another, so every shape that drops
// the config from the line has to get it from somewhere else.
func TestAddonSecretsWhereTheLineDoesNotNameTheConfig(t *testing.T) {
	cases := []struct {
		name, tool string
		in         any
		out        string
	}{
		{"uci export", "uci_get", nil, "package passwall\n\nconfig nodes 'n1'\n\toption uuid 'CANARY'\n"},
		{"raw file diff under a path header", "pkg_config_diff", pkgConfigDiffIn{},
			"=== /etc/config/homeproxy\n--- live  +++ package default  (line diff)\n-\toption uuid 'CANARY'\n"},
		{"raw history diff", "uci_get", uciGetIn{Config: "passwall", History: "diff:x"}, "-\toption uuid 'CANARY'\n"},
		{"ubus uci get", "ubus_call", ubusCallIn{Object: "uci", Method: "get", Args: map[string]any{"config": "passwall"}},
			`{"values":{"n1":{".type":"nodes","uuid":"CANARY"}}}`},
		{"ubus uci get of one option", "ubus_call",
			ubusCallIn{Object: "uci", Method: "get", Args: map[string]any{"config": "openclash", "option": "address"}},
			`{"value":"https://example.com/s/CANARY"}`},
		{"ubus uci changes, keyed by config", "ubus_call", ubusCallIn{Object: "uci", Method: "changes"},
			`{"changes":{"passwall":[["set","n1","uuid","CANARY"]]}}`},
		{"ubus reply with a link in a neutral field", "ubus_call", nil, `{"log":["vless://CANARY@example.com:443"]}`},
	}
	for _, c := range cases {
		if got := maskForTool(c.tool, c.in, c.out, nil, true); strings.Contains(got, "CANARY") {
			t.Errorf("%s leaked:\n%s", c.name, got)
		}
	}
}

func TestAddonSecretsInTheAuditLogAndManagedFiles(t *testing.T) {
	args := uciApplyIn{Changes: []UCIChange{
		{Config: "passwall", Section: "n1", Option: "uuid", Value: "CANARY"},
		{Config: "homeproxy", Section: "subscription", Option: "subscription_url", Values: []string{"https://example.com/CANARY"}},
		{Config: "x", Section: "a", Option: "endpoint", Value: "vless://CANARY@example.com:1"},
	}}
	if got := fmt.Sprint(redact(args)); strings.Contains(got, "CANARY") {
		t.Errorf("audit arguments leaked: %s", got)
	}
	cron := "0 4 * * * curl -s 'https://example.com/ping?token=CANARY'\n0 5 * * * wget http://u:CANARY@example.com/x\n"
	if got := maskFileText(cron); strings.Contains(got, "CANARY") {
		t.Errorf("managed file leaked: %s", got)
	}
}

// A read now hands out "<redacted>" inside values that are only partly secret. Writing such a
// value back would replace the real secret with the mask, so it is refused.
func TestTheMaskIsNeverWrittenBack(t *testing.T) {
	for _, c := range []UCIChange{
		{Config: "ddns", Section: "a", Option: "update_url", Value: "http://<redacted>@example.com"},
		{Config: "wireless", Section: "w", Option: "key", Value: redacted},
		{Config: "x", Section: "a", Op: "add_list", Option: "l", Value: "vless://<redacted>"},
		{Config: "x", Section: "a", Op: "set_list", Option: "l", Values: []string{"ok", "a?token=<redacted>"}},
	} {
		if err := validateChange(c); err == nil || !strings.Contains(err.Error(), "mask") {
			t.Errorf("%+v was accepted (err %v)", c, err)
		}
	}
	in := managedFileIn{Action: "write", Kind: "crontab", Content: "0 4 * * * curl 'https://example.com/?token=<redacted>'\n"}
	if err := in.validate(); err == nil || !strings.Contains(err.Error(), "mask") {
		t.Errorf("a file holding the mask was accepted (err %v)", err)
	}
}
