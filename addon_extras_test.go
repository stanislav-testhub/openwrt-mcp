package main

import (
	"context"
	"strings"
	"testing"
)

// ROADMAP 9.1 and the add-on design note: following one name through the DNS path, two more
// verbs, and the doctor's report of two add-ons colliding on a packet mark. The nslookup output
// is BusyBox's, seen against a dnsmasq on a loopback port in an OpenWrt 25.12.7 rootfs.

func nslookupSays(server, name, answer string) string {
	head := "Server:\t\t" + server + "\nAddress:\t" + server + "\n\n"
	switch answer {
	case "":
		return head + "** server can't find " + name + ": NXDOMAIN\n\n** server can't find " + name + ": NXDOMAIN\n"
	}
	return head + "Name:\t" + name + "\nAddress: " + answer + "\n\n** server can't find " + name + ": REFUSED\n"
}

func TestDNSPathFollowsOneNameHopByHop(t *testing.T) {
	f := newFakeRouter(t)
	withFixtureRoot(t)
	f.on("ubus call rc list", `{"adguardhome":{"enabled":true,"running":true,"start":30,"stop":4}}`)
	f.on("uci -q get dhcp.@dnsmasq[0].server", "127.0.0.1#5354 127.0.0.1#5355 9.9.9.9\n")
	f.on("nslookup ads.example.com 127.0.0.1:53", nslookupSays("127.0.0.1:53", "ads.example.com", "0.0.0.0"))
	f.on("nslookup ads.example.com 127.0.0.1:5354", nslookupSays("127.0.0.1:5354", "ads.example.com", ""))
	f.fail("nslookup ads.example.com 127.0.0.1:5355", ";; connection timed out; no servers could be reached")

	got := netDiagText(t, netDiagIn{Action: "dns_path", Target: "Ads.Example.com."})
	wantAll(t, got,
		"ads.example.com at port 53, what clients get: 0.0.0.0, which is how a blocker answers",
		"ads.example.com at 127.0.0.1:5354: no such name",
		"ads.example.com at 127.0.0.1:5355: no answer",
	)
	// A server elsewhere is not asked: the lookup would be one more party that sees the name.
	for _, a := range f.argvList() {
		c := strings.Join(a, " ")
		if strings.Contains(c, "9.9.9.9") && strings.Contains(c, "nslookup") {
			t.Errorf("asked an outside server: %s", c)
		}
	}
	if _, _, err := netDiag(context.Background(), netDiagIn{Action: "dns_path", Target: "not a name"}); err == nil {
		t.Error("a target that is not a domain was accepted")
	}
}

func TestDNSPathShowsARealAddressAsItIs(t *testing.T) {
	f := newFakeRouter(t)
	withFixtureRoot(t)
	f.on("ubus call rc list", `{}`)
	f.on("uci -q get dhcp.@dnsmasq[0].server", "\n")
	f.on("nslookup example.com 127.0.0.1:53", nslookupSays("127.0.0.1:53", "example.com", "192.0.2.7"))
	got := netDiagText(t, netDiagIn{Action: "dns_path", Target: "example.com"})
	wantAll(t, got, "example.com at port 53, what clients get: 192.0.2.7")
	mustNotContain(t, got, "blocker answers")
}

func TestAcmeRenewAndOpenNDSDeauth(t *testing.T) {
	f := newFakeRouter(t)
	withFixtureRoot(t)
	f.on("ubus call rc list", `{"acme":{"enabled":true,"running":false,"start":50,"stop":10},"opennds":{"enabled":true,"running":true,"start":95,"stop":10}}`)
	f.on("/etc/init.d/acme renew", "Starting certificate issuance/renewal in the background; see system log for progress.")
	if out, err := callControl(t, serviceControlIn{Name: "acme", Action: "renew"}); err != nil || !strings.Contains(out, "in the background") {
		t.Errorf("acme renew: %q %v", out, err)
	}

	f.on("ndsctl deauth aa:bb:cc:00:11:22", "Client aa:bb:cc:00:11:22 deauthenticated.")
	f.on("ndsctl deauth 192.168.1.9", "Client 192.168.1.9 not found.")
	if out, err := callControl(t, serviceControlIn{Name: "opennds", Action: "deauth", Arg: "AA:BB:CC:00:11:22"}); err != nil || !strings.Contains(out, "deauthenticated") {
		t.Errorf("deauth: %q %v", out, err)
	}
	if _, err := callControl(t, serviceControlIn{Name: "opennds", Action: "deauth", Arg: "192.168.1.9"}); err == nil {
		t.Error("a client openNDS does not know was reported as deauthenticated")
	}
	before := len(f.argvList())
	for _, bad := range []string{"", "-h", "aa:bb", "all", "192.168.1.9 x", "fe80::1"} {
		if _, err := callControl(t, serviceControlIn{Name: "opennds", Action: "deauth", Arg: bad}); err == nil {
			t.Errorf("deauth accepted %q", bad)
		}
	}
	for _, a := range f.argvList()[before:] {
		c := strings.Join(a, " ")
		if strings.HasPrefix(c, "ndsctl") {
			t.Errorf("a refused argument reached ndsctl: %s", c)
		}
	}

	var scopes []string
	for _, b := range presets["operator"] {
		if contains(b.tools, "service_control") {
			scopes = b.scopes
		}
	}
	if !matchAny(scopes, "acme.renew") || matchAny(scopes, "opennds.deauth") {
		t.Error("@operator should renew certificates and not drop portal clients")
	}
}

func TestDoctorReportsAddOnsWritingTheSameMark(t *testing.T) {
	f := newFakeRouter(t)
	root := withFixtureRoot(t)
	f.on("nft -t list ruleset", syntheticMarks)
	if healthFindings(context.Background()).byID("mark-clash") != nil {
		t.Error("read a ruleset with no routing add-on installed")
	}
	installAddonConfig(t, root, "pbr")
	installAddonConfig(t, root, "tailscale")
	got := healthFindings(context.Background()).byID("mark-clash")
	if got == nil || !strings.Contains(got.evidence, "pbr and tailscale both write mark 0x40000") {
		t.Fatalf("want the pbr/tailscale clash, got %+v", got)
	}
	// What a working podkop and tailscale write (read off a real router): no finding. podkop
	// setting the whole mark is a note for net_diag path, not a fault.
	f.on("nft -t list ruleset", liveFormMarks)
	if x := healthFindings(context.Background()).byID("mark-clash"); x != nil {
		t.Errorf("a working setup was reported: %+v", x)
	}
}
