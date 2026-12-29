package main

import (
	"path"
	"strings"
)

// Secrets that the name rule in audit.go cannot see (ROADMAP 9.1, L4). Two kinds: an option that
// is a credential in one config and something harmless in another (a proxy node's uuid, against a
// filesystem's in fstab), and a credential carried inside a value (a URL or a proxy link), which
// is masked wherever it stands.

// configSecrets names, per UCI config, the options that are credentials there. The names come from
// each project's own subscription and config code (lower case; matching ignores case).
var configSecrets = map[string][]string{
	"ddns":      {"update_url"}, // freedns and others put the whole credential in an unnamed query
	"homeproxy": {"uuid", "subscription_url", "hysteria_auth_payload", "tls_reality_short_id"},
	"nikki":     {"uuid", "url"},
	"openclash": {"uuid", "address"}, // address: a subscription link
	"passwall":  {"uuid", "url", "hysteria_obfs", "reality_shortid"},
	"passwall2": {"uuid", "url", "hysteria_obfs", "reality_shortid"},
	"podkop":    {"subscription_url"},
}

// secretIn is secretOptionNamed for an option of a known config ("" when it is not known).
func secretIn(config, name string, extra []string) bool {
	if secretOptionNamed(name, extra) {
		return true
	}
	for _, n := range configSecrets[config] {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

var (
	// A proxy share link is a credential from the scheme on.
	reShareLink = lazyRegexp(`(?i)\b(vless|vmess|trojan|ssr?|hysteria2?|hy2|tuic|anytls|juicity|naive\+https?)://[^\s'"<>\\]+`)
	// scheme://userinfo@
	reURLUser = lazyRegexp(`\b([A-Za-z][A-Za-z0-9+.-]*)://([^\s'"/?#<>]+)@`)
	// ?token=... &key=... and the like.
	reURLQuery = lazyRegexp(`(?i)([?&](?:[a-z0-9_.-]*(?:token|secret|passw|apikey|api_key|psk)[a-z0-9_.-]*|(?:auth_?)?key|auth|pwd|sig)=)([^&\s'"#;<>]+)`)
	// [PASSWORD], $TOKEN: a template, not a secret.
	rePlaceholder = lazyRegexp(`^(?:\[[A-Z_]+\]|\$\{?\w+\}?)(?::(?:\[[A-Z_]+\]|\$\{?\w+\}?))?$`)

	rePackageLine  = lazyRegexp(`^[-+ ]?package[ \t]+'?([A-Za-z0-9_-]+)'?[ \t]*$`)
	reConfigHeader = lazyRegexp(`^(?:===|---|\+\+\+) /etc/config/([A-Za-z0-9_-]+)`)
)

// maskURLSecrets masks the credentials inside the links and URLs of s, and nothing else.
func maskURLSecrets(s string) string {
	if strings.Contains(s, "://") {
		s = reShareLink.ReplaceAllString(s, "${1}://"+redacted)
		s = reURLUser.ReplaceAllStringFunc(s, func(m string) string {
			sub := reURLUser.FindStringSubmatch(m)
			scheme, user := sub[1], sub[2]
			switch strings.ToLower(scheme) {
			case "http", "https", "ftp": // a lone user here is usually a token
			default:
				if !strings.Contains(user, ":") {
					return m // ssh://git@host
				}
			}
			if rePlaceholder.MatchString(user) {
				return m
			}
			return scheme + "://" + redacted + "@"
		})
	}
	if !strings.ContainsAny(s, "?&") {
		return s
	}
	return reURLQuery.ReplaceAllStringFunc(s, func(m string) string {
		sub := reURLQuery.FindStringSubmatch(m)
		if rePlaceholder.MatchString(sub[2]) {
			return m
		}
		return sub[1] + redacted
	})
}

// configNamedBy is the config a line says the following lines belong to, or cur.
func configNamedBy(line, cur string) string {
	if m := rePackageLine.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	if m := reConfigHeader.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return cur
}

// configOfInput is the config a tool call is about, for the output shapes whose lines do not
// name it (a raw diff of a config file).
func configOfInput(in any) string {
	switch t := in.(type) {
	case uciGetIn:
		return t.Config
	case uciApplyIn:
		if cfg, _, err := parseHistoryID(t.Restore); err == nil {
			return cfg
		}
	case pkgConfigDiffIn:
		if t.Path != "" {
			name, _, _ := strings.Cut(path.Base(t.Path), ".")
			return name
		}
	case ubusCallIn:
		cfg, _ := t.Args["config"].(string)
		return cfg
	}
	return ""
}

// holdsTheMask reports a value that carries the mask a read put in place of a secret. Writing it
// would replace the secret with the mask.
func holdsTheMask(v string) bool { return strings.Contains(v, redacted) }

const maskWriteBack = "holds " + redacted + ", the mask a read puts in place of a secret; writing it would replace the real secret. " +
	"Send the real value, or leave this one unchanged"
