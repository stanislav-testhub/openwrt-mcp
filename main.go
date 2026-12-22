package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"
)

// openwrt-mcp -- an MCP server hosted on an OpenWrt router.
// Copyright (c) 2026 Ian Williams. OpenWrt 25.12 port: see CHANGELOG.md.
//
// Released under the MIT Licence. See the LICENSE file.

var version = "1.9.0"

const sourceURL = "https://github.com/stanislav-testhub/openwrt-mcp (based on github.com/GlassOnTin/openwrt-mcp)"

const (
	defaultConfigPath = "/etc/config/openwrt-mcp"
	defaultStatePath  = "/etc/openwrt-mcp"
)

func randToken() string {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	log.SetFlags(0)
	configPath := flag.String("config", defaultConfigPath, "path to the UCI config file")
	statePath := flag.String("state", defaultStatePath, "directory for tokens, audit log and pending state")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	// Every command that touches state refuses a web-served directory, not just `serve`: `pair`
	// would otherwise write token digests there.
	must(checkNotWebServed(*statePath))

	switch args[0] {
	case "serve":
		s, err := NewServer(*configPath, *statePath)
		must(err)
		must(s.Serve())

	case "stdio":
		// What an SSH forced command runs: bridges this process's stdin/stdout to the daemon.
		fs := flag.NewFlagSet("stdio", flag.ExitOnError)
		client := fs.String("client", os.Getenv("OPENWRT_MCP_CLIENT"), "client name the policy applies to")
		must(fs.Parse(args[1:]))
		cfg, err := LoadConfig(*configPath)
		must(err)
		if cfg.Socket == "" {
			die("the stdio bridge is disabled (option socket '' in %s)", *configPath)
		}
		ensureDaemon(cfg)
		switch err := runBridge(cfg.Socket, *client); {
		case errors.Is(err, errCallFailed):
			os.Exit(1) // a failed call: the reason is already on stderr
		case errCode(err) == codeTimeout:
			die("%v\n%s", err, daemonStartingLine) // the only TIMEOUT the bridge itself returns
		default:
			must(err)
		}

	case "authorize-key":
		var noGrant bool
		args, noGrant = takeFlag(args, "--no-grant")
		if len(args) != 3 {
			die("usage: openwrt-mcp authorize-key <client> '<ssh public key line>' [--no-grant]\n" +
				"  binds a dedicated key to the stdio bridge for <client> in /etc/dropbear/authorized_keys")
		}
		line, err := authorizeKey("/etc/dropbear/authorized_keys", args[1], args[2])
		must(err)
		fmt.Printf("added to /etc/dropbear/authorized_keys:\n  %s\n\n"+
			"Point your MCP client at:  ssh -T -i <that key> -p <ssh port> root@<router>\n", line)
		startClient(os.Stdout, *configPath, args[1], noGrant)

	case "revoke":
		if len(args) != 2 {
			die("usage: openwrt-mcp revoke <client>   (removes every policy for the client)")
		}
		n, err := removePolicies(*configPath, args[1])
		must(err)
		fmt.Printf("removed %d policy block(s) for %q\n", n, args[1])
		auditCLI(*configPath, "revoke", "", fmt.Sprintf("removed %d policy block(s) for %q", n, args[1]))

	case "pair":
		var noGrant bool
		args, noGrant = takeFlag(args, "--no-grant")
		if len(args) != 2 {
			die("usage: openwrt-mcp pair <client-name> [--no-grant]")
		}
		ts, err := LoadTokens(tokensPath(*statePath))
		must(err)
		raw, err := ts.Mint(args[1])
		must(err)
		// Printed once and never recoverable: only the SHA-256 digest is stored.
		fmt.Println(raw)
		startClient(os.Stderr, *configPath, args[1], noGrant) // stdout is the token alone
		if cfg, err := LoadConfig(*configPath); err == nil && cfg.Listen == "" {
			fmt.Fprintln(os.Stderr, "note: option listen is empty, so the HTTP transport is off and this token has nothing to open")
		}

	case "unpair":
		if len(args) != 2 {
			die("usage: openwrt-mcp unpair <client-name>")
		}
		ts, err := LoadTokens(tokensPath(*statePath))
		must(err)
		fmt.Printf("revoked %d token(s) for %q\n", ts.Revoke(args[1]), args[1])

	case "clients":
		ts, err := LoadTokens(tokensPath(*statePath))
		must(err)
		for _, c := range ts.Clients() {
			fmt.Println(c)
		}

	case "allow":
		var shellOK bool
		args, shellOK = takeFlag(args, "--shell-equivalent")
		if len(args) == 4 && args[2] == "@all" {
			if !shellOK {
				die("refusing: @all lets %s run anything root can, for the duration given; add --shell-equivalent if that is what you mean", args[1])
			}
			if err := checkPermitAllDuration(args[3]); err != nil {
				die("%v", err)
			}
			if err := permitAllMFA(*statePath, args[1]); err != nil {
				die("%v", err)
			}
			fmt.Fprintf(os.Stderr, "warning: "+permitAllWarning+"\n", args[3])
			blocks := permitAllBlocks()
			replaced := replaceExpired(*configPath, args[1], blocks[0].tools, blocks[0].scopes)
			must(appendPolicy(*configPath, args[1], strings.Join(blocks[0].tools, ","), "*", args[3]))
			fmt.Printf("granted %s full access for %s; end it with: openwrt-mcp revoke %s\n", args[1], args[3], args[1])
			auditCLI(*configPath, "grant", "*", fmt.Sprintf("%s: full access (@all) for %s", args[1], args[3]))
			printReplaced(replaced)
			break
		}
		if len(args) == 4 && strings.HasPrefix(args[2], "@") {
			blocks, err := expandPreset(args[2])
			must(err)
			replaced := 0
			for _, b := range blocks {
				replaced += replaceExpired(*configPath, args[1], b.tools, b.scopes)
				must(appendPolicy(*configPath, args[1], strings.Join(b.tools, ","), strings.Join(b.scopes, " "), args[3]))
			}
			fmt.Printf("granted %s preset %s (%d policy blocks) for %s; the daemon picks it up without a restart\n",
				args[1], args[2], len(blocks), args[3])
			auditCLI(*configPath, "grant", "", fmt.Sprintf("%s: preset %s for %s", args[1], args[2], args[3]))
			printReplaced(replaced)
			break
		}
		if len(args) != 5 {
			die("usage: openwrt-mcp allow <client> <tool[,tool...]> <scope-glob[ scope-glob...]> <duration|never> [--shell-equivalent]\n" +
				"       openwrt-mcp allow <client> @readonly|@routine|@operator <duration|never>\n" +
				"  e.g. openwrt-mcp allow claude-code uci_apply 'dhcp.* wireless.*.disabled' 30d")
		}
		var tools []string
		for _, t := range strings.Split(args[2], ",") {
			if t = strings.TrimSpace(t); t != "" && !validTool(t) {
				die("unknown tool %q (tools: %s)", t, strings.Join(allToolNames, ", "))
			} else if t != "" {
				tools = append(tools, t)
			}
		}
		if hit := shellEquivalentNames(tools, strings.Fields(args[3])); len(hit) > 0 {
			msg := fmt.Sprintf("this grant lets %s run %s, and each of those runs any program as root or sets root's password: it is a root shell whatever the other scopes say",
				args[1], describeShellEquivalent(hit))
			if !shellOK {
				die("refusing: %s\n  add --shell-equivalent if that is what you mean", msg)
			}
			fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
		}
		must(checkScopes(args[3]))
		replaced := replaceExpired(*configPath, args[1], tools, strings.Fields(args[3]))
		must(appendPolicy(*configPath, args[1], args[2], args[3], args[4]))
		fmt.Printf("granted %s -> %s on '%s' for %s; the daemon picks it up without a restart\n",
			args[1], args[2], args[3], args[4])
		auditCLI(*configPath, "grant", args[3], fmt.Sprintf("%s: %s on %s for %s", args[1], args[2], args[3], args[4]))
		printReplaced(replaced)

	case "prune":
		fs := flag.NewFlagSet("prune", flag.ExitOnError)
		olderThan := fs.String("older-than", "0s", "keep grants that expired less than this long ago, e.g. 7d")
		must(fs.Parse(args[1:]))
		if fs.NArg() != 0 {
			die("usage: openwrt-mcp prune [--older-than <duration>]   (deletes expired grants)")
		}
		age, err := parseDuration(*olderThan)
		if err != nil {
			die("bad duration %q for --older-than", *olderThan)
		}
		if age < 0 {
			die("--older-than must not be negative: that would delete grants that are still live")
		}
		cfg, err := LoadConfig(*configPath)
		must(err)
		n, err := removeExpired(*configPath, time.Now().Add(-age), func(*Policy) bool { return true })
		must(err)
		if n > 0 {
			auditorFor(cfg).Record(AuditEvent{Time: nowISO(), Client: "<cli>", Tool: "prune",
				Outcome: OutcomeOK, Summary: fmt.Sprintf("removed %d expired grant(s), --older-than %s", n, *olderThan)})
		}
		fmt.Printf("removed %d expired grant(s)\n", n)

	case "policies":
		cfg, err := LoadConfig(*configPath)
		must(err)
		if len(cfg.Policies) == 0 {
			fmt.Println("(none -- every gated tool is denied)")
		}
		for _, p := range cfg.Policies {
			exp := "never"
			if !p.Expires.IsZero() {
				exp = p.Expires.Format(time.RFC3339)
				if time.Now().After(p.Expires) {
					exp += " (EXPIRED)"
				}
			}
			state := ""
			if !p.Enabled {
				state = " [disabled]"
			}
			fmt.Printf("%s%s\n  tools:  %s\n  scopes: %s\n  rate:   %d/min\n  expires:%s\n",
				p.Client, state, strings.Join(p.Tools, ", "), grantLimits(p.Scopes, p.CallTexts), p.MaxPerMin, exp)
			if hit := p.shellEquivalent(); len(hit) > 0 {
				fmt.Printf("  shell-equivalent: %s (a root shell)\n", describeShellEquivalent(hit))
			}
			if len(p.ApproveTools)+len(p.ApproveScopes) > 0 {
				fmt.Printf("  approve: tools %s; scopes %s (each call waits for a yes: `openwrt-mcp approve <id>`, LuCI or chat)\n",
					orDash(p.ApproveTools), orDash(p.ApproveScopes))
			}
		}

	case "mfa":
		// Enrolment is CLI-only for the same reason pair/allow are: the secret is credential
		// material, and nothing reachable over the network should be able to mint or read it.
		ms, err := LoadMFA(mfaPath(*statePath))
		must(err)
		sub := ""
		if len(args) > 1 {
			sub = args[1]
		}
		switch sub {
		case "enrol", "enroll":
			if len(args) < 3 || len(args) > 4 {
				die("usage: openwrt-mcp mfa enrol <client> [device-label]\n" +
					"  the label names this router in your authenticator; defaults to the hostname")
			}
			device := ""
			if len(args) == 4 {
				device = args[3]
			}
			secret, uri, err := ms.Enrol(args[2], "openwrt-mcp", device)
			must(err)
			// Printed once, like a pairing token -- but unlike one this IS recoverable from
			// the state file, so say plainly that the file is credential material.
			fmt.Printf("Enrolled %q. Scan this in your authenticator app:\n\n  %s\n\n"+
				"  secret: %s\n\n"+
				"Then require it for the tools that matter, e.g. in %s:\n"+
				"  list mfa_tools 'exec'\n"+
				"  list mfa_tools 'uci_apply'\n"+
				"  option mfa_window '15m'\n\n"+
				"The daemon picks this up without a restart.\n"+
				"The secret is stored at %s/mfa (mode 0600); anyone who reads it can generate codes.\n",
				args[2], uri, secret, defaultConfigPath, *statePath)

		case "status", "":
			clients := ms.Clients()
			if len(clients) == 0 {
				fmt.Println("(no clients enrolled -- no tool requires a second factor)")
			}
			for _, c := range clients {
				fmt.Printf("%s: enrolled\n", c)
			}
			cfg, err := LoadConfig(*configPath)
			must(err)
			for _, c := range clients {
				gated := false
				for _, p := range cfg.Policies {
					gated = gated || (p.Client == c && len(p.MFATools) > 0)
				}
				if !gated {
					fmt.Printf("  NOTE: no policy requires a code for %q, so nothing is gated. Only a config policy\n"+
						"        with mfa_tools is gated; grants from allow or the LuCI page never are.\n", c)
				}
			}
			for _, p := range cfg.Policies {
				if len(p.MFATools) > 0 {
					fmt.Printf("  policy %s requires a code for: %s (window %s)\n",
						p.Client, strings.Join(p.MFATools, ", "), p.MFAWindow)
					if !ms.Enrolled(p.Client) {
						fmt.Printf("  WARNING: %q has no enrolled secret, so those tools cannot be unlocked.\n"+
							"           Run: openwrt-mcp mfa enrol %s\n", p.Client, p.Client)
					}
				}
			}

		default:
			die("usage: openwrt-mcp mfa enrol <client> | openwrt-mcp mfa status")
		}

	case "status":
		// Backs the LuCI status page (via rpcd file.exec); --json is the
		// machine-readable form of exactly what the text output shows.
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		lines := fs.Int("audit", 20, "how many recent audit entries to include (0 for none)")
		all := fs.Bool("all", false, "list expired grants too, not just their count")
		must(fs.Parse(args[1:]))
		must(runStatus(*configPath, *statePath, *lines, *asJSON, *all))

	case "diag":
		// Paste-ready for a bug report: see diag.go for what is masked and what is left out.
		fs := flag.NewFlagSet("diag", flag.ExitOnError)
		n := fs.Int("audit", 20, "how many recent audit entries to include (0 for none)")
		detail := fs.Bool("detail", false, "also print each entry's scope, summary and error text (masked)")
		must(fs.Parse(args[1:]))
		must(runDiag(os.Stdout, *configPath, *n, *detail))

	case "connect":
		// Runs on the operator's PC, not the router: nothing here reads the router's config.
		must(connectMain(args[1:]))

	case "wg-show":
		// Hands a client config left by wg_new_client to the operator's terminal, so the private
		// key never has to pass through a model's context. Flags may come after the name.
		keep, name := false, ""
		for _, a := range args[1:] {
			switch {
			case a == "--keep" || a == "-keep":
				keep = true
			case name == "" && !strings.HasPrefix(a, "-"):
				name = a
			default:
				die("usage: openwrt-mcp wg-show <client name> [--keep]")
			}
		}
		if name == "" {
			die("usage: openwrt-mcp wg-show <client name> [--keep]")
		}
		cfg, err := LoadConfig(*configPath)
		must(err)
		must(runWGShow(os.Stdout, cfg, name, keep))

	case "approve", "deny":
		// Out-of-band answer to a held call (ROADMAP 6.1): the daemon sees it through the request mirror.
		if len(args) != 2 {
			die("usage: openwrt-mcp " + args[0] + " <request-id>   (a request for one call; grants are given with `allow`)")
		}
		msg, err := cliDecide(rpcdEnv{configPath: *configPath, statePath: *statePath, requestsPath: sysPath(requestsPath)}, args[1], args[0] == "approve")
		must(err)
		fmt.Println(msg)

	case "rpcd":
		// What /usr/libexec/rpcd/openwrt-mcp runs: the LuCI approval methods (rpcd.go).
		os.Exit(runRpcd(rpcdEnv{configPath: *configPath, statePath: *statePath, requestsPath: sysPath(requestsPath)},
			args[1:], os.Stdin, os.Stdout))

	case "version":
		if code := versionMain(args[1:], os.Stdout); code != 0 {
			os.Exit(code)
		}

	default:
		if fn, ok := extraCommands[args[0]]; ok {
			os.Exit(fn(args[1:]))
		}
		die("unknown command %q", args[0])
	}
}

// extraCommands holds commands that exist only in special builds (scrub_cmd.go, -tags capture).
var extraCommands = map[string]func(args []string) int{}

// startClient gives a newly connected client its starting access and says on w what that is.
func startClient(w io.Writer, configPath, client string, noGrant bool) {
	if noGrant {
		fmt.Fprintf(w, "it may do nothing yet; grant it something: openwrt-mcp allow %s @readonly 30d\n", client)
		return
	}
	given, err := grantStarting(configPath, client)
	if err != nil {
		fmt.Fprintf(w, "warning: the client is connected but its starting access is not written: %v\n", err)
		return
	}
	if !given {
		fmt.Fprintf(w, "%s keeps the permissions it already has (openwrt-mcp policies)\n", client)
		return
	}
	auditCLI(configPath, "grant", "", fmt.Sprintf("%s: starting preset @%s", client, startingPreset))
	fmt.Fprintf(w, "%s may read and make small changes (@%s); anything bigger asks you first.\n"+
		"  only look: openwrt-mcp revoke %s && openwrt-mcp allow %s @readonly never\n", client, startingPreset, client, client)
}

// checkScopes refuses a scope that would be stored but could never match: a comma (tools are
// comma-separated, scopes are space-separated), a quote (it would end the UCI value) or a
// placeholder bracket (a copied <service>.restart).
func checkScopes(scopes string) error {
	for _, sc := range strings.Fields(scopes) {
		if strings.ContainsAny(sc, "<>{}") {
			return fmt.Errorf("bad scope %q: looks like a placeholder, name the real scope", sc)
		}
		if strings.ContainsAny(sc, "'\"\x00") {
			return fmt.Errorf("bad scope %q: quotes are not allowed", sc)
		}
		if strings.Contains(sc, ",") {
			return fmt.Errorf("bad scope %q: separate scopes with spaces, not commas", sc)
		}
	}
	return nil
}

// auditCLI records a grant change made on the command line. A change still happens when the
// config cannot be loaded for the audit path: the grant is what the operator asked for.
func auditCLI(configPath, tool, scope, summary string) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return
	}
	auditorFor(cfg).Record(AuditEvent{Time: nowISO(), Client: "<cli>", Tool: tool, Scope: scope,
		Outcome: OutcomeOK, Summary: summary})
}

// appendPolicy adds a policy block to the UCI config. Grant management is CLI-only and is
// deliberately not exposed as an MCP tool, so there is no tool for a policy to cover and
// therefore no self-escalation path through the policy system itself.
func appendPolicy(configPath, client, tools, scopes, duration string) error {
	return appendPolicies(configPath, client, []presetPolicy{{tools: strings.Split(tools, ","), scopes: strings.Fields(scopes)}}, duration)
}

// appendPolicies writes one block per grant, all of them in one write: an answer to a card is
// granted whole or not at all.
func appendPolicies(configPath, client string, blocks []presetPolicy, duration string) error {
	// Every value is written inside single quotes, so a quote or a newline in one would end the
	// value and let the rest be read as more UCI -- corrupting the file that holds every grant.
	// The client name must also be one the stdio bridge can actually present.
	if !reClientName.MatchString(client) {
		return fmt.Errorf("bad client name %q: use letters, digits, '.', '_' or '-' (max 64)", client)
	}
	for _, p := range blocks {
		if err := checkScopes(strings.Join(p.scopes, " ")); err != nil {
			return err
		}
		if _, _, err := parseCallLines(p.calls); err != nil {
			return err
		}
		if strings.ContainsAny(strings.Join(p.calls, ""), "'\n\r\x00") {
			return fmt.Errorf("bad call text: quotes and line breaks are not allowed")
		}
	}
	var expires string
	if duration != "never" {
		d, err := parseDuration(duration)
		if err != nil {
			return err
		}
		expires = time.Now().Add(d).Format(time.RFC3339)
	}
	var b strings.Builder
	for _, p := range blocks {
		b.WriteString("\nconfig policy\n")
		fmt.Fprintf(&b, "\toption client\t'%s'\n", client)
		for _, t := range p.tools {
			if t = strings.TrimSpace(t); t != "" {
				fmt.Fprintf(&b, "\tlist tools\t'%s'\n", t)
			}
		}
		for _, sc := range p.scopes {
			fmt.Fprintf(&b, "\tlist scopes\t'%s'\n", sc)
		}
		for _, c := range p.calls {
			fmt.Fprintf(&b, "\tlist calls\t'%s'\n", c)
		}
		if expires != "" {
			fmt.Fprintf(&b, "\toption expires\t'%s'\n", expires)
		}
		b.WriteString("\toption enabled\t'1'\n")
	}

	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

// replaceExpired deletes client's expired grants for exactly these tools and scopes, so that
// granting the same thing again (`allow claude-code @operator 2h`, day after day) replaces the
// old block instead of piling up another one.
func replaceExpired(configPath, client string, tools, scopes []string) int {
	n, err := removeExpired(configPath, time.Now(), func(p *Policy) bool {
		return p.Client == client && len(p.Calls) == 0 && sameSet(p.Tools, tools) && sameSet(p.Scopes, scopes)
	})
	must(err)
	return n
}

func printReplaced(n int) {
	if n > 0 {
		fmt.Printf("replaced %d expired grant(s) with the same tools and scopes\n", n)
	}
}

// parseDuration extends time.ParseDuration with 'd' for days, since grants are
// naturally expressed in days and Go's parser stops at hours.
func parseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		var days float64
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, "d"), "%f", &days); err != nil {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func usage() {
	fmt.Fprintf(os.Stderr, `openwrt-mcp %s -- an MCP server hosted on the router

  serve                                       run the daemon (loopback TCP + root-only unix socket)
  stdio    --client <name>                    bridge stdin/stdout to the daemon (SSH forced command)
  authorize-key <client> '<pubkey>'           bind a dedicated SSH key to the stdio bridge
                                              (a new client may make small changes, @routine; --no-grant: nothing)
  pair     <client>                           mint a bearer token for the HTTP transport, printed once
  unpair   <client>                           revoke every token for a client
  clients                                     list paired (HTTP) clients
  allow    <client> <tools> <scopes> <dur>    grant a standing policy (a shell-like exec needs --shell-equivalent)
  allow    <client> @readonly|@routine|@operator <dur> grant a preset (@routine: small changes without asking)
  allow    <client> @all <dur<=24h> --shell-equivalent   permit everything, briefly (a root shell)
  revoke   <client>                           remove every policy for a client (config: %s)
  policies                                    show current grants
  approve|deny <request-id>                   answer a held call that a policy marks approve (once)
  prune    [--older-than <dur>]               delete expired grants (audited)
  status   [--json] [--audit N] [--all]        daemon state, pairings, grants, recent audit
  mfa      enrol <client> [device] | status   optional TOTP second factor for gated tools
  wg-show  <client name> [--keep]             print a WireGuard client config left by wg_new_client, then delete it
  rpcd     list | call <method>               the LuCI approval methods, run by rpcd (not for a terminal)
  diag     [--audit N] [--detail]              version, board, policy shape and recent audit, with addresses and names masked
  connect  --client <c> --host <router> ...    (on your PC) make the key and set up an MCP client
  connect doctor --host <router> ...           (on your PC) check key, forced command, daemon and tools
  version   [--check]                          print the version; --check asks GitHub for a newer release

Connect an MCP client either way:
  stdio: ssh -T -i <mcp key> root@router          (key bound with authorize-key)
  http:  ssh -N -L 8730:127.0.0.1:8730 root@router, then http://127.0.0.1:8730/mcp + bearer token
`, version, defaultConfigPath)
	flag.PrintDefaults()
}

func must(err error) {
	if err != nil {
		log.Fatalf("openwrt-mcp: %v", err)
	}
}

func die(format string, a ...any) {
	log.Fatalf("openwrt-mcp: "+format, a...)
}

// orDash lists the words of a list, or "-" when it is empty.
func orDash(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return strings.Join(l, " ")
}
