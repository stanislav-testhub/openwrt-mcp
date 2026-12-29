#!/bin/sh
# Runs inside an OpenWrt rootfs container (CI, ROADMAP 9.7): install the add-ons that have an
# adapter, start the two daemons that answer "which services exist", and let the real-target tests
# read every adapter against the real package. Nothing is started: this covers detection, UCI
# parsing and the installed-but-not-running path.
#
#   docker run --rm -v "$PWD:/w" openwrt/rootfs:x86-64-25.12.7 sh /w/realtarget_addons.sh
#
# Fails when a package does not install or its adapter does not show up, so a package renamed or
# dropped upstream is noticed. Not listed: the community-feed proxy stacks and podkop, which are
# not in the official feeds.
set -eu
mkdir -p /var/lock /var/run /var/state

# package:service, the service being the init script the adapter is keyed by
ADDONS="
acme-common:acme adblock:adblock adblock-fast:adblock-fast adguardhome:adguardhome aria2:aria2
banip:banip cloudflared:cloudflared collectd:collectd dawn:dawn ddns-scripts:ddns frpc:frpc
frps:frps hd-idle:hd-idle https-dns-proxy:https-dns-proxy keepalived:keepalived
ksmbd-server:ksmbd lldpd:lldpd minidlna:minidlna miniupnpd-nftables:miniupnpd
mosquitto-nossl:mosquitto mwan3:mwan3 netbird:netbird nextdns:nextdns nlbwmon:nlbwmon
nut-upsmon:nut-monitor opennds:opennds openvpn-openssl:openvpn pbr:pbr qosify:qosify
samba4-server:samba4 smartdns:smartdns sqm-scripts:sqm strongswan-swanctl:swanctl stubby:stubby
tailscale:tailscale tor:tor transmission-daemon:transmission travelmate:travelmate ttyd:ttyd
unbound-daemon:unbound usteer:usteer v2raya:v2raya vnstat2:vnstat watchcat:watchcat
wifischedule:wifi_schedule zerotier:zerotier
"

if command -v apk >/dev/null 2>&1; then
	update() { apk update; }
	add() { apk add "$1"; }
else
	update() { opkg update; }
	add() { opkg install "$1"; }
fi
update >/tmp/update.log 2>&1 || { tail -5 /tmp/update.log; exit 1; }

expect=
failed=
for a in $ADDONS; do
	pkg=${a%%:*}
	# a mirror hiccup is not what is under test: one retry
	if add "$pkg" >/tmp/add.log 2>&1 || add "$pkg" >/tmp/add.log 2>&1; then
		expect="$expect ${a#*:}"
	else
		echo "did not install: $pkg: $(tail -1 /tmp/add.log)"
		failed=1
	fi
done

ubusd &
sleep 1
rpcd &
sleep 2

ADDON_EXPECT="$expect" /w/realtarget.test -test.v -test.timeout 10m \
	-test.run '^TestRealAddonAdaptersAnswerOnThisRouter$|^TestRealDoctorAndAuditWithAddons$'
[ -z "$failed" ]
