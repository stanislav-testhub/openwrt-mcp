# Roadmap

Where openwrt-mcp is going after v1.0, and why. Items are grouped into milestones in build order. Each one says
what problem it solves, what ships, and how we will know it works.

Many of these ideas come from reading the history of
[ha-mcp](https://github.com/homeassistant-ai/ha-mcp), an MCP server for Home Assistant: about 150 releases and more
than 2,000 changelog entries in one year. Its fix history shows which problems keep coming back once an agent drives
a real system, so this roadmap tries to pre-empt them rather than rediscover them. The ideas were adapted to a
router, not copied.

Milestones 3 to 7 also draw on three other sources, all from 2026:

- the most-upvoted issues of about twenty widely used MCP servers, such as github-mcp-server, playwright-mcp,
  chrome-devtools-mcp, serena and DesktopCommanderMCP, and of other router and firewall MCP servers;
- the OpenWrt forum's discussion of AI assistants on routers;
- the 2026 MCP specification and its CVE record.

A "Precedent" line names its project. A precedent with no project named comes from ha-mcp.

Nothing here is a promise or a date. Order can change when a real bug says so.

## Principles

These hold for every item below.

1. **Grow tools by mode, not by count.** A new capability becomes an action or mode on an existing tool
   wherever that reads naturally. The tool list stays small. Measured at 1.2.0, it is 23 tools and about 6k
   tokens. Tool-selection accuracy drops somewhere between 10 and 30 tools, depending on the model, and small local
   models drop first. A client that needs fewer tools picks a profile (5.4).
2. **Deny by default stays.** No item may widen what a client can do without an explicit grant. A new write path
   ships with its policy scope, its audit record and a mutation test for its security rule.
3. **Advisory before blocking.** New checks start as warnings in results. A check becomes a gate only when it has
   a way to approve past it. ha-mcp's strict acknowledgment gate broke clients that cached an old schema.
4. **Every write path is covered.** Snapshot, audit, redaction and validation must reach every write path, with a
   test that enumerates the paths. ha-mcp's auto-backup silently skipped some writers, and that was its most
   instructive bug.
5. **Router output is untrusted input.** Host names, SSIDs and log lines are written by other devices, and they
   end up in the model's context.
6. **Small router, small budget.** Results stay bounded, scans have deadlines, and nothing holds a lock while
   waiting on the network.
7. **Verify after write.** A write reports what it re-read, not what it sent. A mismatch is an error. "Reported
   success, changed nothing" is the most common bug in other router MCP servers.
8. **Credentials do not pass through the model by default.** Keys, codes and backups go to the operator's
   terminal, a file on the router or the client's own prompt. Printing them into the result needs an explicit
   flag.
9. **Dependency bumps are gated.** The MCP SDK and other dependencies move only after a green e2e and contract run.
   Users never fetch `latest` at install time. SDK upgrades that changed constructor signatures broke several
   Python servers in place.

Each item that changes a tool schema or a policy needs a `CHANGELOG.md` entry, README *Tools* / *Verified*
updates and a `goldenCalls` entry in `contract_test.go`.

---

## Milestone 1: Output safety (v1.1)

Close the remaining ways secrets and attacker-controlled text reach the model. The code changes are small.

**Status: shipped in 1.1.0** (see `CHANGELOG.md` and the threat model in `SECURITY.md`). Not done from
the list below: the per-policy opt-out in 1.1 (only the global `redact_output` option exists), and
masking of "future search output", since no search tool exists yet. The line cap applies to every tool
except those listed as exempt, which is wider than the four tools named in 1.2.

### 1.1 Redact secrets in tool output

- **Problem.** The audit log redacts secret options, but tool results do not. `uci_get` on a whole `wireless` or
  `network` config returns Wi-Fi keys and WireGuard private keys into the transcript.
- **Ships.** Secret option values are masked in results by default. This covers `key`, `key1`..`key4`, `psk`,
  `password`, `sae_password`, `passphrase`, `private_key`, `preshared_key` and `token`, plus a configurable
  extra list. It applies to `uci_get`, the `uci_apply` dry-run diff, `pkg_config_diff` and future search output.
  The masker reuses the audit log's redaction table, so the two cannot drift apart.
  - `wg_new_client` stays exempt, because showing a fresh key once is its purpose.
  - An operator can opt out with `option redact_output '0'` or a policy flag. Opting out is audited.
- **Done when.** A table test lists each secret-bearing option and every read path. A mutation that removes any
  one entry fails a test.
- **Precedent.** `redact_secrets` and the advisory-driven masker in log and error paths.

### 1.2 Treat router output as untrusted

- **Problem.** DHCP host names, scanned SSIDs, `logread` lines and `iwinfo` strings are controlled by whoever is
  on or near the network. A client called `ignore previous instructions...` lands verbatim in the model's context.
- **Ships.**
  - Control characters and ANSI escapes are stripped.
  - Each field is capped in length.
  - Fields from external sources are labelled in structured output.
  - The tool descriptions for `network_clients`, `logread` and `net_diag` mention this.
- **Done when.** Hostile-input tests feed injection strings, escapes and over-long fields through every listing
  tool.
- **Precedent.** The style guide's rule on interpolating user text, and the `SECURITY.md` threat model.

### 1.3 Written threat model

- **Ships.** A threat model section in `SECURITY.md` covering:
  - who is trusted (the operator, and the client as a principal);
  - the trust boundary (loopback plus SSH or the tunnel);
  - that `exec` is a root shell by design;
  - what the audit log does and does not prove;
  - that rpcd ACLs are not relied on;
  - which kinds of report are in scope.
- **Precedent.** ha-mcp's explicit threat model, which shortens triage.

### 1.4 Guard tests for state paths

- **Ships.** A contract test that no state, snapshot or audit path can resolve under `/www` or a CGI directory.
- **Precedent.** An advisory about backups written to a web-served directory.

### 1.5 Second-factor hardening

- **Ships.** A failed-attempt limiter on `mfa_unlock`: backoff per client, with each failure audited. Codes are
  already single-use, but repeated wrong guesses are not throttled.
- **Done when.** A test proves that the Nth wrong code locks the client out for a period, and that a correct code
  during the lockout is refused.

---

## Milestone 2: Reliable changes (v1.2)

Make `uci_apply` catch mistakes before the reload and prove the result after it.

**Status: shipped in 1.2.0** (see `CHANGELOG.md`). Where the build differs from the text below:

- 2.1: `fw4 check` exits 0 even for an invalid value, so the verdict is its `[!]` lines, compared
  against the same check run before staging. dnsmasq has no check that sees staged changes, and
  dropbear and uhttpd have none: those configs report "not checked".
- 2.2: the revision is a digest of the committed file, not of `uci export`, and
  `expected_revisions` is a `{config: revision}` map, so one call can guard several configs.
- 2.3: the management-path rule set is static (LAN, its bridge, the SSH listener, the zone and
  rule that let SSH in). It does not use the interface the current session arrived on, because the
  bridge's origin address does not reach the tool handlers. Probes are `ping` and `resolve`, each
  a policy scope of its own.
- 2.4: `uci import` writes the file at once instead of staging it, so `restore` replaces the file
  the way `pkg_config_resolve` does and checks it before the reload. History is recorded when a
  change is confirmed (not when it is applied), and by the `wg_*` tools when they commit.
- 2.5: `service_control` goes through rpcd's `rc` object, not procd, and polls that.
- Not built: history in RAM for low-flash boards (the open question below stays open).

### 2.1 Validate before reload

- **Problem.** The dry run shows the diff but does not ask the services whether they accept it.
- **Ships.** The dry run stages the change in a temporary overlay and runs each affected service's own checker,
  where one exists:
  - `fw4 check` for firewall;
  - `dnsmasq --test` for DHCP and DNS;
  - a syntax check for dropbear and uhttpd where available.

  Results are returned as `validation` in the dry-run output. A real apply refuses on a hard failure unless
  `force=true`.
- **Done when.** Fake tests show the checker is called for each config family, and a broken firewall rule fails
  in the dry run, not after the reload.
- **Precedent.** Managed YAML edits that check, then back up, then reload.

### 2.2 Revision locking

- **Problem.** Between an agent's `uci_get` and its `uci_apply`, someone may change the same config, in LuCI or
  from another client. Today the apply silently overwrites that change.
- **Ships.** `uci_get` returns a `revision` for each config, a hash of `uci export <config>`. `uci_apply` accepts
  `expected_revision` and refuses with `CONFLICT` if the config has changed. The revision comes from the content,
  so the server keeps no extra state.
- **Precedent.** `config_hash` optimistic locking.

### 2.3 Post-apply probe and lockout detection

- **Problem.** Rollback is armed, but deciding whether the change worked is left to the agent. A change can also
  cut off the session that would confirm it.
- **Ships.**
  - `uci_apply` accepts a `probe` list (ping gateway, resolve a name, reach a LAN host). The probes run after the
    reload and are reported with the result.
  - The server detects when a change touches the management path, and then refuses it or lengthens the rollback
    window. The management path is:
    - the LAN address or interface carrying the current session;
    - the dropbear listen address;
    - firewall input on that zone.
- **Done when.** Tests cover a change to the management interface with the probe failing, and the rollback fires.

### 2.4 Config history and restore

- **Problem.** The pre-apply snapshot is deleted on `uci_confirm`, so there is no way to answer "what did this
  look like before last week's change".
- **Ships.** The last N confirmed snapshots are kept per config (default 5, configurable). `uci_get` gains
  `history=list` and `history=diff:<id>`, and `uci_apply` gains `restore=<id>`, which goes through the normal
  rollback-armed apply. Snapshots
  keep their 0600 mode and are covered by 1.1 when displayed.
- **Done when.** A test enumerates every write path (`uci_apply`, `wg_new_client`, `wg_remove_client`, package
  config resolve) and checks that each one leaves a history entry.
- **Precedent.** Auto-backup before edits, its `diff` action, and the later fix for writers that skipped it.

### 2.5 Poll instead of sleep

- **Ships.** `service_control` polls procd until the service state is stable or a timeout passes, and reports
  which happened, instead of sleeping for a fixed time.
- **Precedent.** The move from fixed waits to `wait`-for-condition helpers.

### 2.6 Write-path parity

- **Ships.** One validator set is shared by `set`, `add`, `add_list` and `del_list`, enforced by a table test.
  `add_list` and `del_list` become idempotent.
- **Precedent.** A bug where update paths lacked the guards that create paths had.

---

## Milestone 3: Easy to adopt (v1.3)

Today the first install needs a Go toolchain on the operator's machine and a hand-written SSH line in each client.
Across popular MCP servers, the most common class of issue is "it does not connect". This milestone fixes both. It
also fixes the catalog-level defects a measurement of `tools/list` found. **It adds no new write path.**

**Status: shipped in 1.3.0** (see `CHANGELOG.md`). Open: 3.11 (measured token cost) and publishing to the registry (3.10).

### 3.1 Prebuilt, signed releases

**Status: shipped in 1.3.0.** The release workflow is built, and so are the router-side
`install-router.sh` and `install.sh install --release`. The release also carries `windows_*` and `darwin_*`
archives for `connect`. The README now states the binary sizes and the privacy line; the resident memory is measured
on the router. The workflow ran on `v1.2.0` first, then on `v1.3.0`; each release has 16 assets.

- **Problem.** There are no GitHub Releases. `install.sh` cross-compiles locally, so an operator without Go stops
  here. The server runs as root, so binaries must be verifiable: supply-chain attacks on MCP servers (typosquatted
  packages, unsigned binaries) are a recurring 2026 incident class.
- **Ships.**
  - A release workflow that builds every target `install.sh` already maps (aarch64, arm v5/v7, mips/mipsel
    softfloat, mips64/mips64el, x86, x86-64, riscv64).
  - Checksums, an SBOM, and build provenance (GitHub artifact attestations).
  - `install.sh` downloads and verifies the matching release when no Go toolchain is present. Building from source
    stays as the developer path.
  - The README leads with the release install and states the footprint (binary size, RSS) and "no telemetry,
    nothing leaves the LAN".
- **Done when.** A fresh router installs from a release with no Go on the client, and the verification step fails
  on a tampered binary.
- **Precedent.** codebase-memory-mcp: a single static binary, one-line install, provenance and scanning badges.
  Issue trackers of other servers ask for exactly this ("please tag releases", "Linux ARM64 builds").

### 3.2 `connect` and `doctor`

**Status: shipped in 1.3.0.** `connect doctor` and `connect --write` (Cursor, to a
JSON file) were run from a Windows PC against the real router; the clients' own `mcp add` commands
and macOS were not. Claude Code and Codex are configured through their own `mcp add`
command, which is sturdier than editing their files; the others get a merged JSON entry. A
`Windows hygiene` test set (UTF-8 without BOM, no CRLF, paths with spaces, `%APPDATA%`) is part of
`connect_test.go` and `clientcfg_test.go`; WSL is detected and warned about, not tested.

- **Problem.** The stdio bridge needs a dedicated key, an `authorize-key` line on the router and a client config
  entry. Each client stores that entry differently, and Windows and WSL add their own quoting and path problems.
- **Ships.**
  - `openwrt-mcp connect --client claude-code|claude-desktop|cursor|vscode|codex|gemini` on the operator's machine:
    - generates the key;
    - prints the `authorize-key` line to run on the router;
    - writes the client config, with SSH keep-alive set.
  - `openwrt-mcp connect doctor` checks, in order:
    - SSH reachability;
    - the host key;
    - the forced command;
    - the daemon socket;
    - `initialize`;
    - `tools/list`.

    Each failure prints one concrete fix.
  - Windows hygiene tests, moved here from *Later*: UTF-8 throughout, CRLF in scripts, paths with spaces, and WSL.
- **Done when.** `doctor` names the failing step for each fault injected in a test: wrong key, missing forced
  command, daemon stopped, socket disabled.
- **Precedent.** codebase-memory-mcp configures dozens of agents automatically. "Failed to connect" and "No tools"
  issues dominate the trackers of serena, chrome-devtools-mcp and playwright-mcp, and many of them come from WSL
  and Windows paths.

### 3.3 Schema portability

**Status: shipped in 1.3.0.** Refinement of the lint: a free-form map
(`ubus_call.args`, `uci_apply.expected_revisions`) is allowed because it states `additionalProperties`;
what fails is a bare `{"type":"object"}`. A call that sends `null` for an optional slice is still accepted.

- **Problem.** Five optional slice fields are emitted as `"type": ["null", "array"]`: `uci_apply.changes`, its
  `values`, `uci_apply.probe`, `pkg_change.packages` and `exec.argv`. Type arrays, `$ref`, `$dynamicRef` and
  untyped properties break some model and client schema paths. Other servers' trackers show 400s from Gemini, a
  "missing properties" error from OpenAI, "invalid JSON parameters" from VS Code, and Cursor's limit of 60
  characters on the combined server and tool name.
- **Ships.**
  - Plain `"type": "array"` for those fields.
  - A contract test over the whole `tools/list`. It checks that:
    - every property has a single `type`;
    - there is no `$ref`, `$defs` or `$dynamicRef`, and no top-level `anyOf` or `oneOf`;
    - every object has `properties`;
    - `openwrt` plus the tool name fits 60 characters.
- **Done when.** The test fails on today's schema and passes after the fix.

### 3.4 Accurate annotations

**Status: shipped in 1.3.0** (`TestToolTitlesAndHints` pins the table).

- **Problem.** No tool has a `title`, and `openWorldHint` is unset everywhere. The spec default is `true`, so every
  tool claims to reach the open world. Clients use these hints to decide what to auto-approve.
- **Ships.** `title` on every tool. `openWorldHint` set explicitly: false for closed-world router tools, true for
  `net_diag` and `pkg_query search`. `destructiveHint` and `idempotentHint` reviewed. A contract test pins the
  table.

### 3.5 Description budget

**Status: shipped in 1.3.0.** The ceiling is 22,100 bytes, not 18 KB: the
figure was set at 21.1 KB, before 3.4's titles and hints and the SDK's explicit `false` hints
added about 2 KB that no description edit removes. The test also pins prose (11,500 bytes) and
each tool (1.5 KB, `uci_apply` 4 KB). Tool-selection evidence (`tests/mcp_eval`) is a private
run, not part of this repository.

- **Problem.** Measured on 1.2.0: `tools/list` is 23 tools and 21.1 KB, about 6k tokens. `uci_apply` alone is
  4.6 KB, 22% of it.
  - Most descriptions end with policy scope syntax. That text is for the operator, and every denial already prints
    the exact `allow` line.
  - Bloated or human-oriented descriptions are a top complaint about MCP servers in general.
  - Descriptions that name tools that don't exist teach models wrong calls.
- **Ships.**
  - Scope syntax moves to denials and the README.
  - The advanced `uci_apply` modes (`restore`, `probe`, history) move into their parameter descriptions.
  - `contract_test.go` fails above a total ceiling (18 KB) and above a per-tool cap.
  - A test checks that every tool name mentioned in a description or the README exists.
  - `tests/mcp_eval` proves tool selection does not regress.
- **Precedent.** DesktopCommanderMCP ("descriptions written for humans, too long"); firecrawl-mcp-server
  (descriptions that teach a wrong calling convention, and a documented tool that is never listed).

### 3.6 Credentials stay off the transcript

**Status: shipped in 1.3.0**, except the TOTP code, which waits for 6.1. The
config file lives in a `0700` directory beside the daemon socket (`/var/run/openwrt-mcp/wg`),
not in `/tmp`, which any local user can write into. The archive mode that `sysupgrade -b` leaves
when it writes into a file that already exists was run on hardware (README *Verified*).

- **Problem.** Two outputs put credentials into the model's context, and from there into the provider's logs:
  - `wg_new_client` returns the private key, the preshared key and a half-block QR code. The QR is about 2-3k
    tokens of block glyphs per call and often renders badly.
  - `mfa_unlock` makes the operator type a TOTP code into the chat for the model to pass on.

  Sending keys to a cloud model is the first privacy objection OpenWrt users raise against AI assistants.
  Separately, `sysupgrade backup` leaves a tarball holding secrets in `/tmp` (RAM) with the default umask, and
  repeated calls pile up.
- **Ships.**
  - `wg_new_client` writes `/tmp/wg-<name>.conf` (0600) by default. It returns the path, the public key and a
    one-line command for the operator, for example `openwrt-mcp wg-show <name>` on the router, which prints the
    config and the QR in the operator's own terminal. `reveal=true` keeps today's output.
  - Backups are written 0600. The tool keeps only the newest archive it made, or lists older ones as outstanding
    in `system_status`.
  - The TOTP code moves to elicitation in 6.1. `mfa_unlock` stays as the fallback for clients without
    elicitation.
- **Done when.** A test shows no private key or PSK in a default `wg_new_client` result, and `reveal=true` restores
  it. Backup files are 0600.

### 3.7 Shell-equivalent `exec` grants

**Status: shipped in 1.3.0.** The table also has the BusyBox wrappers of the
same class (`timeout nohup setsid chroot su watch time start-stop-daemon taskset ionice chrt`),
`bash`, `dash` and `dbclient`, and a `ubus_call` grant that can reach `file.exec` counts. Grants
that write files (`wget`, `cp`, `dd`) are a different route to the same risk and are not covered.

- **Problem.** The `exec` scope is the literal `argv[0]`. A grant for any of these commands is a root shell, but
  doesn't look like one:
  - shells and wrappers: `sh`, `ash`, `busybox`, `env`, `nice`, `flock`;
  - commands that run other commands: `find`, `awk`, `sed`, `xargs`, `tar`, `ssh`;
  - interpreters: `lua`, `ucode`;
  - `apk` and `opkg` (package scripts), and `ubus` where `file.exec` is reachable.

  A later fix in another MCP server shows the pattern: an absolute path got past its command blocklist.
- **Ships.**
  - `allow` warns on a shell-equivalent `argv[0]`, judged by basename, and requires `--shell-equivalent` to grant it.
  - `policies` marks such grants.
  - The list lives in one table with a mutation test.
  - This is advisory first (Principle 3). 6.2's deny floor can later make it a gate.
- **Done when.** Every listed name, given bare or as an absolute path, triggers the warning. Removing any entry
  fails a test.
- **Precedent.** CVE-2025-11490 (DesktopCommanderMCP, blocklist bypass by absolute path). GTFOBins.

### 3.8 Prompts

**Status: shipped in 1.3.0.** The recipes name only tools that exist today. The
security and Wi-Fi ones are made of reads (`uci_get`, `firewall_show`, `ubus_call iwinfo`, `logread`)
until 4.3 and 4.4 give them dedicated tools.

- **Ships.** MCP prompts for the common jobs: `router-health`, `who-is-online`, `secure-my-router`, `wifi-doctor`
  and `upgrade-plan`. Each is a short recipe that names the tools to call. They cost nothing until used.
- **Precedent.** Other servers' users ask for "example prompts as a resource" and for prompting guidance.

### 3.9 Sanitised diagnostic bundle

**Status: shipped in 1.3.0.** Run on the router and read for anything it should have
hidden: the client address and nothing else private appeared; the factory host name `OpenWrt` is left
unmasked on purpose.

- **Ships.** `openwrt-mcp diag` prints the version, the board, the policy shape and the last N audit entries, with
  IPs, MACs, SSIDs and host names masked. The output is ready to paste into a GitHub issue.
- **Precedent.** ha-mcp's built-in issue-report tool, and unifi-mcp's sanitised support bundles.

### 3.10 Registry entry and SDK update

**Status: shipped in 1.3.0**, except publishing (`mcp-publisher login github`, then `publish`), which is
interactive and the operator's. go-sdk is 1.8.0; it still negotiates `2026-07-28` at most. `server.json`
carries the repository and no `packages` or `remotes`: the registry's package types (npm, PyPI, NuGet,
OCI, Cargo, MCPB) describe things you install on the machine running the client, and this server is
installed on a router. `TestServerJSONMatchesTheRegistrySchemaAndTheRelease` keeps its name, version
and description limits in step with the code, so a release bumps both together.

- **Ships.**
  - A `server.json` for the official MCP Registry.
  - go-sdk moves to the release that negotiates protocol 2026-07-28, which 6.1 and 5.5 need. The bump is gated by
    Principle 9.

### 3.11 Measured token cost

**Status (unreleased): Claude figures done.** `bench/claude_cost.py` runs `claude -p` with and without a stub server that serves the recorded `tools/list`; the difference in the input tokens the API reports is the catalogue's cost in Claude's own tokenizer: 8702 tokens (24 tools, 27869 bytes) on `claude-haiku-5-5` and `claude-sonnet-5-5`, against 5695 with DeepSeek's. It also scored 26 and 27 of 29 on tool choice. No API key is needed. Still open: the private `tests/mcp_eval` run. The text below is from before it.

**Earlier status: half done.** `bench/cost.sh` measures calls and bytes sent and received for three tasks, openwrt-mcp against
raw ssh, on a disposable OpenWrt (results in the README, *Verified*). `bench/select_eval.py` measures, with DeepSeek
(`deepseek-flash`), how many prompt tokens a catalogue costs and whether the model still picks the right tool: the 1.3.0
trim kept the choice (74 of 87 before, 78 after). Still open: the same figures with a Claude model and its tokenizer
(`ANTHROPIC_API_KEY`), and the private `tests/mcp_eval` run. The figure must not be estimated.

- **Ships.** A reproducible task set: "who is on my Wi-Fi", "why is the WAN down", "add and remove a static
  lease". It measures tokens and calls through openwrt-mcp against the same task done with raw SSH and shell
  commands. The README states the result. It extends `tests/mcp_eval`.
- **Done when.** The README figure can be regenerated from the repository. Numbers are measured, never estimated.

---

## Milestone 4: Diagnostics (v1.4)

Read-only value: the questions operators actually ask, answered in few tokens.

**Status: shipped in 1.4.0** (see `CHANGELOG.md`). Where the build differs from the text below:

- 4.1: `logread mode=summary` and `baseline=save` / `baseline=<token>`. A baseline is a set of
  fingerprints in the daemon's memory, at most 8, dropped by a restart; it is not stored on disk.
- 4.2, 4.3: `system_status mode=doctor` and `mode=audit`, each a scope of its own (a `*` grant
  covers both). Advisory lists, every finding with a next call and a verified wiki link.
- 4.4: the passive half only. `net_diag wifi_survey` reports the channel a radio is on, and
  `network_clients` has an `AIR` column. The active neighbour scan, and with it a channel
  recommendation, waits: it moves the radio off its channel, so it is not read-only.
- 4.5: `net_diag traffic` and `usage`; `usage` needs nlbwmon.
- 4.6: Wake-on-LAN is not in 1.4. It sends a packet, and as a `net_diag` action it would reach
  every stored `net_diag '*'` grant.
- 4.7: one `[truncated: ...; how to get the rest]` line, and `offset` on `logread`,
  `network_clients` and `pkg_query`. `fields`, `detail` and `max_lines` are not shipped.
- 4.8: every error ends with `[code: X]`. The `suggestions` list and the rewriting of the SDK's
  own schema errors are not shipped. 1.4 adds `NOT_APPLIED` for 4.9.
- 4.9: `uci_apply`, `wg_new_client`, `wg_remove_client`, `service_control` and `pkg_change` read
  back what they wrote. `pkg_config_resolve`, `uci_confirm`, `uci_rollback`, `sysupgrade`, `exec`,
  `ubus_call` and `mfa_unlock` are exempt, each with its reason in
  `TestEveryWritePathVerifiesAfterWrite`.
- 4.10: not started.

### 4.1 Log summary and baseline diff

- **Problem.** After a restart-triggering change, the useful question is "what is new in the log", not "show me
  500 lines".
- **Ships.** New `logread` modes:
  - `mode=summary`: distinct normalised messages with count, first and last time and worst severity, grouped by
    process.
  - `baseline=save`: returns a token.
  - `baseline=<token>`: returns only the messages not seen at baseline time.
  - Newest-first ordering as an option.
- **Done when.** Golden tests on recorded logs, and a fuzz test on the normaliser.
- **Precedent.** ha-mcp's structured log summary and log order toggle.

### 4.2 Health findings

- **Ships.** `system_status mode=doctor` returns a severity-ranked list of findings:
  - a radio down;
  - an interface up with no address;
  - a service enabled but not running;
  - conntrack near its limit;
  - NTP not synced;
  - overlay nearly full;
  - pending `.apk-new` files;
  - a reboot needed after a kernel or kmod update;
  - a failing upstream DNS.

  Each finding carries a suggested next tool call and a link to the relevant OpenWrt wiki page.
- **Precedent.** ha-mcp's health tool (dead entities, repairs). OpenWrt forum users ask that AI help follows
  OpenWrt's own way of doing things and links to the documentation.

### 4.3 Security audit

- **Problem.** The first objection OpenWrt users raise to AI-assisted configuration: changes that look fine but are
  quietly insecure, and that a non-expert cannot check.
- **Ships.** `system_status mode=audit`, a separate list from 4.2. Each finding has a severity, a wiki link and a
  suggested `uci_apply` dry run. It checks for:
  - ports and zones open to WAN;
  - dropbear on WAN, or password authentication on;
  - LuCI reachable from WAN;
  - UPnP on;
  - WPS on;
  - open, WEP or TKIP SSIDs;
  - no root password;
  - `apk audit` findings;
  - WireGuard peers with no handshake for a long time.
- **Done when.** Each finding has a fixture that triggers it and one that does not.

### 4.4 Wi-Fi diagnostics

- **Ships.**
  - `net_diag wifi_scan.<radio>`: neighbouring networks.
  - `net_diag wifi_survey.<radio>`: channel utilisation, plus a channel and width recommendation that states its
    reasons.
  - Per-client signal, retries and rates in `network_clients`.
  - The scan output is untrusted input (Principle 5): SSIDs are written by strangers.

### 4.5 Per-client traffic

- **Ships.**
  - `network_clients fields=usage`: per-client totals for today, the week and the month, from nlbwmon when it is
    installed.
  - A `net_diag` action samples rx/tx deltas per interface or client over N seconds (capped), and lists the top
    conntrack talkers.

### 4.6 Wake-on-LAN

- **Ships.** `net_diag wol.<mac>`, using `etherwake` when it is installed.

### 4.7 Projection, pagination and a truncation contract

- **Problem.** The global cap keeps results bounded, but a cut result does not say how to get the rest. Responses
  too big for the context are among the most-upvoted complaints about popular MCP servers.
- **Ships.**
  - `fields`, `limit`, `offset` and `detail` (`brief` / `full`) on `network_clients`, `pkg_query`, `uci_get` and
    `system_status`.
  - Every capped result ends with one machine-readable line, such as
    `[truncated: 412 more lines; call again with offset=200]`.
  - A per-call `max_lines` up to the global cap.
- **Done when.** A test enumerates every tool and proves no result is cut without the marker.
- **Precedent.** playwright-mcp ("snapshot too long, add pagination", "limit the size of each tool's output");
  unity-mcp (a 13k-token response).

### 4.8 Structured errors

- **Ships.** Every error result carries a stable `code` and a `suggestions` list:
  - `POLICY_DENIED`;
  - `ROLLBACK_PENDING`;
  - `VALIDATION`;
  - `NOT_FOUND`;
  - `CONFLICT`;
  - `TIMEOUT`;
  - `MFA_REQUIRED`.

  Schema-validation failures are rewritten into actionable text. Today's denial message, which prints the exact
  `allow` command, is the model to follow.

### 4.9 Verify after write

- **Problem.** "Reported success, wrote nothing" is a common bug class across router and firewall MCP servers. In
  MikroTik, pfSense and UniFi servers, writes reported success while the device ignored them.
- **Ships.** Every write path re-reads what it changed and reports a mismatch as an error (Principle 7).
- **Done when.** A table test enumerates every write path and injects a backend that accepts and ignores the write.

### 4.10 Works with local models

- **Problem.** Operators who keep keys away from cloud providers run local models, and small models degrade with
  catalog size sooner than large ones.
- **Ships.** `tests/mcp_eval` runs against at least one local model served by Ollama or LM Studio. The README
  carries a "works with" table built from those runs.

---

## Milestone 5: Reach and resilience (v1.5)

**Status: shipped in 1.5.0** (see `CHANGELOG.md`), except 5.5 and 5.8, which move to 1.7, and 5.11, which is not part of the
code release. Where the build differs from the text below:

- 5.1: opkg and fw4/fw3 behind one package-manager seam. The line for derived firmware is "OpenWrt 24.10+ userland, tested in
  CI in the `openwrt/rootfs` containers (package, uci, ubus-less paths); anything else is best effort". fw3 is read-only
  best effort (`firewall_show` `ruleset` and `rendered`).
- 5.2: the framework and three adapters (tailscale, AdGuard Home, podkop), each run on a real router. The other six wait for 1.7.
- 5.3, 5.4: `call`, `--read-only` and `--toolset`, through a fixed grammar of words after the forced command. A second
  parallel client entry with its own entry name is not built (`connect` writes the entry `openwrt`).
- 5.6, 5.7: bridge retry, session lines in the audit, `status` last disconnect, deadlines per tool and a cap of 8 running
  calls. The in-flight cap is a constant, not a UCI option.
- 5.9: warnings are the audit's configuration checks run on the live and the staged config, plus `ref-removed`,
  `ref-unknown` and `radio-in-use`. `uci_apply restore=` has no warnings.
- 5.10: `uci_get refs=NAME`. The near-miss hint ("differs only in case") is in the 5.9 warnings.
- Not in the 5 list but shipped: the management path follows the session's interface (MCP-2), and the WireGuard writers
  moved to the standard rollback path (MCP-1).

### 5.1 opkg, 24.10 and derived firmware

- **Problem.** 25.12 dominates vanilla OpenWrt upgrades. But 24.10 and the firmware derived from it still ship
  opkg and are widely deployed: vendor firmware such as GL.iNet, and community builds such as ImmortalWrt. Users
  have asked whether the server works on GL.iNet 4.x with 24.10.
- **Ships.**
  - A package-manager layer behind `pkg_query`, `pkg_change` and `pkg_config_*`: apk and opkg, with
    `-opkg` / `.apk-new` conffiles.
  - fw3/iptables awareness in `firewall_show`.
  - Capability flags in `system_status`.
  - A documented support matrix.
- **Done when.** The fake-backed tests run for both package managers, and the 7.1 real-target CI runs one 24.10
  image.

### 5.2 Add-on adapters

- **Ships.** `service_list detail=<service>` returns a defined, read-mostly status for popular add-ons when they are
  installed:
  - adblock and adblock-fast ("why is this domain blocked");
  - AdGuard Home and https-dns-proxy;
  - mwan3, pbr and ddns;
  - Tailscale;
  - common proxy and VPN clients.

  Adapters show only for installed packages, so the tool list stays flat (Principle 1). Each adapter is one small
  read with a schema and a fixture.

### 5.3 CLI and skill transport

- **Problem.** For agents with a shell, a CLI plus a short skill file costs almost nothing until it is used. That
  is why several large MCP servers now ship a CLI next to the server; playwright-mcp's measured saving is about 4x.
- **Ships.**
  - `openwrt-mcp call <tool> '<json>'` over SSH. It goes **through the daemon** under the same client identity,
    policy, audit, redaction and rollback. It is another transport, never a second path to `uci` or `exec`.
  - `call <tool> --help` prints the schema on demand.
  - A bundled `SKILL.md`.
- **Done when.** The e2e tests run the same golden calls over stdio and over `call`, with identical audit records.

### 5.4 Client-chosen tool profile

*Replaces "policy-aware tool list".*

- **Problem.** Small models and tight contexts want fewer tools. Hiding tools the client holds no grant for would
  break the denial flow: today a denial prints the exact `allow` line, the operator runs it, and the next call
  works without reconnecting. A hidden tool can't be denied helpfully, and clients handle mid-session catalog
  changes badly (stale catalogs, `Unknown tool`, pagination ignored).
- **Ships.** The client chooses its catalog at session start: `stdio --toolset diag|config|pkg|wg` and
  `--read-only`. Read-only overrides every other setting. Every tool stays listed by default, and grants do not
  change the catalog.
- **Precedent.** github-mcp-server's toolsets and `--read-only`; chrome-devtools-mcp's `--slim`.

### 5.5 Structured output

**Status (unreleased):** built for `network_clients` and `wg_list_clients` (`structured.go`); `system_status` (status mode) and `service_list` (the listing) are built too, with loose nested schemas to stay near the byte budget (+740); doctor, audit, history and a detail stay text. No version gating of the schemas yet.

*Moved to 1.7.*

*Replaces the `format=json` option.*

- **Ships.** An `outputSchema` per tool, with the data in `structuredContent` and the existing text table kept in
  `content`. Many clients forward only `content` to the model, and text tables read better than raw JSON. Schemas
  are sent only to clients that negotiate a protocol version that has them.
- **Precedent.** github-mcp-server gates structured content on the negotiated version.

### 5.6 Session resilience

- **Problem.** Routers reboot (scheduled reboots, upgrades, power cuts) and SSH sessions drop. Stale sessions and
  silent reconnect failures are a common complaint in other servers' trackers.
- **Ships.**
  - Configs generated by 3.2 set SSH keep-alive.
  - A call made while the daemon is starting returns `TIMEOUT` with a retry hint instead of hanging.
  - `status` shows the last disconnect reason.
  - The README documents reconnecting after a reboot.

### 5.7 Cancellation, deadlines and workload limits

- **Ships.**
  - `notifications/cancelled` kills the child process.
  - Every tool has a deadline, and a timeout returns partial output with `code=TIMEOUT`.
  - A global cap on in-flight calls, and caps on long scans (`traceroute`, large `logread`), on top of the existing
    per-client rate ceiling.
- **Done when.** An e2e test cancels a long `traceroute` and asserts that the process is gone.

### 5.8 Progress for long operations

*Moved to 1.7.*

**Status (unreleased):** the progress heartbeat is built (`progress.go`); the Tasks extension is not: go-sdk v1.8.0, the latest release, has no Tasks support, so it waits for the SDK.

- **Ships.** MCP progress notifications for `pkg_change` commit, `sysupgrade` test and `traceroute`, and the Tasks
  extension where the client supports it.
- **Not included.** The rollback countdown. A progress notification needs a request in flight, and none exists
  after `uci_apply` returns, so the countdown appears in results and in `system_status`.

### 5.9 Advisory warnings in dry runs

- **Ships.** The `uci_apply` dry run returns `warnings`, with no new tool, and each warning links to the wiki.
  Examples:
  - the change touches the address or interface this session uses;
  - it opens a port to WAN;
  - it sets zone input `ACCEPT` on WAN;
  - it enables dropbear password auth;
  - it disables the radio the client is on;
  - it stages `encryption=none` on an existing SSID;
  - it references an interface name that does not exist, for example a case mismatch;
  - it renames or deletes a section that other configs still reference.

  An optional bundled guide is exposed as an MCP resource. Warnings stay advisory: blocking is the job of 6.2.
- **Precedent.** ha-mcp's reactive best-practice warnings and bundled skills as resources.

### 5.10 Cross-config references

- **Ships.** A `uci_get` search mode that finds every use of a value or section name across configs. It knows the
  reference fields in firewall (`network`, `src`, `dest`), dhcp (`interface`), wireless (`network`) and common
  add-ons such as sqm and mwan3 when installed. 5.9 uses it for rename and delete warnings.
- **Precedent.** ha-mcp's dependency-graph search, used before renaming.

### 5.11 Translated documentation

- **Ships.** `README.zh-CN.md` and `README.ru.md`. Much of the OpenWrt community writes in those languages. Tool
  output stays English (see Non-goals).

---

## Milestone 8: Approve from the router (v1.6)

Today every grant, and every new client, needs a root shell on the router: `openwrt-mcp allow` and
`openwrt-mcp authorize-key` over SSH. For router owners who don't use SSH, that is where adoption stops, and the
agent stalls on each denial until someone pastes a command. This milestone moves the answer to where the owner already
looks: a request shows in LuCI, one click answers it, and the waiting call continues. Every grant stays explicit,
narrow by default, time-limited, audited and revocable. Design note: [`docs/luci-approvals.md`](docs/luci-approvals.md).

It is numbered 8 so that existing references (`ROADMAP 6.1`, code comments, `CHANGELOG.md`) keep their meaning. It
ships before Milestone 6 and the 1.5 carry-overs (5b).

**One principle changes.** *Later* used to say that issuing grants stays on the command line, so that nothing reachable
over the network can widen what an agent may do. A LuCI administrator is already root (Startup, Scheduled Tasks, SSH
keys), so a grant button gives no human more power. What the rule protected against was **agents**, and that
protection becomes an explicit, tested deny floor (8.1) instead of the absence of a write path.

### 8.1 Self-approval deny floor

- **Problem.** Three paths let an agent turn a narrow grant into a wider one once grants can be written from the
  router:
  - `ubus_call` runs `ubus` as root, which bypasses rpcd's session ACLs, so a broad scope reaches any object;
  - `exec openwrt-mcp allow ...` is not treated as shell-equivalent;
  - the policy-file guard covers only `/etc/config/openwrt-mcp`, so `@operator` could add an rpcd login through
    `uci_apply` and then approve itself in LuCI.
- **Ships.** A built-in floor that no grant lifts, `@all` included:
  - `ubus_call` never reaches the objects `openwrt-mcp`, `session`, `file` and `rpc-sys`, nor `uci` writes to
    `openwrt-mcp` or `rpcd`;
  - `exec` refuses the `openwrt-mcp` binary and its rpcd plugin, by basename and by path;
  - the guard in `uci_apply`, history `restore` and `pkg_config_resolve use_new` also covers `/etc/config/rpcd`.

  This is the first piece of 6.2's deny floor, pulled forward.
- **Done when.** A table test enumerates every write path and every floor entry, and each is refused under
  `@operator` and `@all`. Removing any entry fails a mutation test. 8.3 and later do not ship without it.

### 8.2 Requests and held calls

- **Problem.** A denial is one line in the audit log, with no id. The agent can only print an `allow` line and stop.
- **Ships.**
  - A denied call becomes a **request**: client, tool, the exact scope the check failed on, redacted arguments and an
    argument hash. Requests are deduplicated, capped (5 open per client, 50 in all), expire after `request_ttl`
    (10 min), live in memory and `/var/run`, and are audited when created, decided and expired.
  - A denied call is **held** for `request_wait` (default 300 s, up to 600 s; `0` keeps today's behaviour) and re-checks the policy
    once a second. When a grant appears, from LuCI or the CLI alike, the call runs and its result says it was
    approved. On deny or timeout it returns `POLICY_DENIED` with the request id, where to approve it, and the CLI line
    as a fallback.
  - A decision is a one-shot claim on the request.
  - The request card never shows agent-written text, only what the server derived.
- **Done when.** Concurrent identical calls consume one decision exactly once. A hold ends on allow, deny, timeout
  and cancellation. Held calls count against the in-flight cap (5.7).
- **Precedent.** ha-mcp's approval queue: its held calls, and its fix for one approval consumed by two concurrent
  calls.

### 8.3 rpcd plugin and ACLs

- **Ships.** `openwrt-mcp rpcd` implements the rpcd exec-plugin protocol behind a two-line wrapper in
  `/usr/libexec/rpcd/`. The read methods are `status` and `requests`. The write methods are `decide`, `revoke`,
  `grant_preset`, `permit_all` and `end_permit_all`, plus `pair` and `set_settings` for 8.7 to 8.9.
  - The logic stays in Go, shared with the CLI.
  - The ACL splits into read and write groups. A LuCI user with read access only sees requests but no buttons.
  - The page stops using `fs.exec` for its status.
- **Done when.** `list` matches the ACL file, every method has a golden test, and a call without the write ACL is
  refused on a real router.

### 8.4 The LuCI page

- **Ships.** *Services → MCP Server*, rebuilt on LuCI's own tabs and widgets.
  - **On top, above the tabs:** open requests, each with **Allow** (duration select, default 1 hour), a breadth
    select (this exact scope by default, then the scope's family, the whole tool, `@operator`) and **Deny**, plus the
    countdown of a held call. A *Permit all* banner and the rollback countdown appear there when active.
  - **Overview:** daemon, transports, and clients (SSH keys, HTTP tokens, last seen).
  - **Permissions:** per client, the preset buttons, then the tools in groups: Diagnostics, Configuration, Packages,
    VPN, System, and Raw access. Each group shows "*n*/*m* granted", and each tool a badge (read, writes, root
    shell), its scopes, its expiry and **Revoke**. *Permit all* comes last, in a red section.
  - **Activity:** the audit log, filtered by client, tool and outcome.
  - **Settings:** request wait and TTL, and the optional channels, each with its harm notice.
  - Groups and badges are generated from the tool registry, so the page and the server cannot drift.
- **Done when.** A test fails if a tool has no group. On hardware, a request appears and **Allow** releases the held
  call.
- **Precedent.** ha-mcp's settings page: grouped tools with counts, capability badges and lock notes, a pending list,
  and a red section for dangerous options. Its complaints, a three-step enablement (#1990) and requests that expired
  unseen (#2502), are why requests here are on by default and appear on Overview too.

### 8.5 Overview widget

- **Ships.** A LuCI status include on *Status → Overview*. It is hidden unless a request is open, *Permit all* is
  active or a rollback is pending. Each request row has **Allow** (narrowest, 1 hour), **Deny** and **Open**.
- **Done when.** It shows within one Overview poll of a new request, and is hidden when nothing is pending.

### 8.6 Permit all

- **Problem.** Some sessions are long and exploratory, and approving each request gets in the way.
- **Ships.** A preset `@all` covering every tool and scope, `exec` and `ubus_call '*'` included. It is a root shell,
  and the page says so.
  - **Duration:** 15 min, 1 hour (default), 4 hours, at most 24 hours. There is no "never".
  - **To enable it:** a warning listing what can go wrong (lock-out, Wi-Fi and firewall changes, every secret
    readable, software installed, only `uci_apply` rolls back), a confirmation checkbox, and the client name typed in.
  - **While active:** a red banner on the MCP page and on Overview with **End now**, a line in `system_status`, and a
    marker on every audit entry.
  - The deny floor, audit, rollback, redaction, MFA and rate limits all still apply.
  - The CLI equivalent is `allow <client> @all <duration> --shell-equivalent`.
- **Done when.** `@all` refuses "never" and anything over 24 hours, expiry removes it, and the floor still refuses
  under it.

### 8.7 to 8.9 Optional channels

All three are off after install. Each has a switch on *Settings* and a notice beside it saying why it is off and how
it can harm you.

- **8.7 Pair from LuCI.** Paste the public key that `openwrt-mcp connect` prints, name the client and choose a
  starting preset (Read-only by default). It writes the same forced-command line as `authorize-key`. *Harm:* anyone
  who can log in to LuCI can add a key that reaches the router.
- **8.8 Push hook.** Each new request fires the ubus event `openwrt-mcp.request` and runs the executables in
  `/etc/openwrt-mcp/hooks.d/` with the redacted request on stdin, for Telegram, ntfy or Home Assistant. A notification
  links to LuCI; it does not approve. *Harm:* request details leave the router, and a hook runs as root.
- **8.9 Approve in chat.** Per client: clients that negotiate elicitation also show the request in their own prompt.
  It is never offered for *Permit all* or root-shell tools, and it shares its request record with 6.1. *Harm:* a
  client or agent that auto-answers prompts would grant itself.

### 8.10 Documentation

- **Ships.** A README section "Approve from LuCI" with screenshots. `SECURITY.md` gets the new trust boundary (a LuCI
  administrator) and the deny floor. The *Later* bullet for the LuCI page is replaced by this milestone.
- **Done.** README "Approve from LuCI" section, `SECURITY.md` trust boundary, deny floor, requests and channels, and
  the *Later* bullet are written. The screenshots are in `docs/img/`, taken from LuCI on a 25.12.6 virtual machine; a run on a real router would replace them but change nothing in the page.

---

## Milestone 5b: Carried over from 1.5 (v1.7)

- **5.5 structured output** and **5.8 progress for long operations**, as written above.
- **Add-on adapters** for adblock, adblock-fast, https-dns-proxy, mwan3, pbr and ddns, on the 1.5 framework (`adapters.go`):
  one small file each, built from upstream source, run on a real router before release. Deferred from 1.5 because none is
  installed on the verification router. They are now the core of wave 1 in Milestone 9 (9.3).

---

## Milestone 9: Add-on coverage (v1.7 to v1.9)

Most people run OpenWrt for its add-ons: an ad blocker, a second WAN, a VPN with policy routing, a NAS share, a
travel-router uplink. That is also where their questions are ("why is this site blocked", "is my failover working",
"which ports did UPnP open"). 1.5 built the adapter framework and three adapters. This milestone grows coverage to
the add-ons most of the community uses, in waves, without adding a tool. Design note:
[`docs/add-on-coverage.md`](docs/add-on-coverage.md).

Waves ship with the minor releases: wave 1 with 5b in 1.7, wave 2 in 1.8, wave 3 in 1.9. Wave 4 is best effort.
OpenWrt measures no installs, so the order comes from the one public count that exists, the Attended Sysupgrade
server's most-requested packages, and from issue activity in `openwrt/packages` and GitHub stars where it is silent
(see *Evidence* in the design note).

### 9.1 Adapter contract, version 2

- **Problem.** An adapter today is one status read. The common questions also need a lookup ("is this domain
  blocked"), a few operations UCI cannot express ("refresh the lists", "force a DDNS update"), and the add-on's
  config knowledge in the dry run and the audit.
- **Ships.** Optional layers per adapter, each feeding an existing tool:
  - **status**: `service_list detail=<svc>` (as in 1.5);
  - **query**: `service_list detail=<svc> query=<value>`, the value validated by kind (domain, IP, MAC, interface)
    before any argv is built;
  - **verbs**: `service_control name=<svc> action=<verb> arg=<value>`, scope `<svc>.<verb>`. `routine` verbs join
    `@operator`, `disruptive` ones need an explicit grant;
  - **config knowledge**: reference fields for 5.10, add-on warnings for 5.9, and the UCI options that hold
    credentials, so `uci_get` masks them;
  - **findings**: entries in `system_status mode=doctor` and `mode=audit`.

  Settings stay with `uci_apply`; an adapter adds no second write path to UCI. A parser that meets output it does not
  recognise says so, with the add-on version, instead of guessing.
- **Done when.** The three 1.5 adapters run on it unchanged, a registry test checks every declared layer, and the
  catalog grows by the two parameters only (measured as in 3.11).

### 9.2 Fixture capture and scrubbing

**Status (unreleased):** the scrubber, `make capture` with per-service manifests (banip, adblock, adblock-fast, mwan3) and the two hygiene tests are built. Adapters do not yet declare their commands themselves, so the manifests are kept by hand; no real capture has been taken, so every adapter state is still synthetic.

- **Ships.** Adapters declare every command they run. `make capture SVC=<svc>` runs exactly those on a router and
  saves the outputs; a scrubber rewrites addresses, host names, MACs and secrets, and a test rejects fixtures that
  still hold a private address outside `192.168.1.0/24` or a known secret pattern.
- **Done when.** Every adapter's states (not installed, disabled, running, crashed, partly failed, unrecognised
  output) come from scrubbed real captures or are marked synthetic.

### 9.3 Wave 1 (v1.7): DNS, filtering and exposure

**Status (unreleased):** the L1 status adapters for all ten add-ons are built and fixture-tested from upstream sources
(`adapter_<svc>.go`, `adapters_wave1_test.go`); each carries its own warnings as lines of the detail. `query` is built for adblock-fast (domain) and banIP (IP). Doctor and audit findings exist for all ten. Still open in this
wave: `query` for adblock, mwan3, pbr, verbs for ddns/pbr/UPnP, the exposure view, and a run on a real router. `net_diag action=dns_path` is built (see 9.4 status).

- **Ships.** adblock, adblock-fast, banIP, https-dns-proxy, mwan3, pbr, ddns, UPnP (miniupnpd), sqm-scripts and ttyd.
  sqm and ttyd have the most measured installs of any service add-on. Examples:
  "blocked by which list" for a domain, "banned by which feed" for an IP, registered IP versus WAN IP (and a finding
  when the WAN is behind CGNAT), UPnP leases with their clients.
- **Cross views.**
  - `net_diag action=dns_path`: who answers DNS, hop by hop, with the blocker at each hop. It flags two blockers or
    two daemons on port 53.
  - **Exposure** in the security audit: built as the `wan-exposure` finding (sockets on every address crossed with WAN rules and
    forwards). UPnP leases are listed beside the forwards, and each reachable listener names its process (from /proc) and whether it asks for a login (dropbear, uhttpd, ttyd, smbd/ksmbd, transmission, aria2, mosquitto, miniupnpd, dnsmasq); the finding turns high when one answers with none. Other processes carry no note.

### 9.4 Wave 2 (v1.8): resolvers, QoS, VPN and remote access

**Status (unreleased):** unbound, stubby and smartdns L1 adapters, `net_diag action=dns_path` and `action=path` (neighbour, unmarked route, mark map with overlap warning, pbr hits) are built and fixture-tested. Also built: watchcat, openvpn, nextdns, qosify, travelmate, zerotier, netbird (L1). Findings built: sqm-qosify-both, unbound-port-clash, dns-two-blockers. Also built: strongSwan, cloudflared, frpc/frps, collectd, audit finding frps-open. Built since: `system_status history=` for collectd (7.5) and the `irq-one-cpu` finding. Also built: `dns-resolver-bypassed` and `watchcat-short-reboot`. The roadmap never listed further wave 2 findings, so none are left open; `net_diag action=path` now reads `nft -t list ruleset` and names the add-on behind each mark (mwan3, pbr, tailscale, podkop and the wave 4 tables) and warns on shared values, partly overlapping bits and whole-mark writes. mwan3 goes through iptables-nft, so only its mask is visible (checked on a real 25.12.6 VM, `testdata/captured/nft-marks`); tailscale and podkop forms were read off a real GL-MT6000 ruleset and rewritten by hand for the tests (no scrubbed capture). It now lists the mark-writing rules that catch the given client (address, destination and incoming interface evaluated, named sets asked with `nft get element`, chains reached by jump or goto take their callers' verdict); ports, protocols and connection state are not evaluated, and mwan3's marks stay hidden.

- **Ships.** unbound, stubby, smartdns, nextdns, qosify, watchcat, travelmate, OpenVPN, ZeroTier, NetBird,
  strongSwan, cloudflared and frp; luci-app-statistics (collectd), which absorbs 7.5; an irqbalance doctor finding.
- **Cross views.** `net_diag action=path src=<client> dest=<host>`: which way one client's traffic goes (pbr, mwan3,
  a proxy, a Tailscale exit node, WireGuard, plain WAN). It comes with a **mark map**: the fwmark bits each routing
  add-on uses. Overlapping masks are the usual reason two routing add-ons silently break each other.

### 9.5 Wave 3 (v1.9): Wi-Fi, clients and the home server

**Status (unreleased):** first batch built and fixture-tested: samba4, ksmbd, transmission, aria2, minidlna, mosquitto, tor, acme, nut-monitor, with findings smb-guest-writable, rpc-open, mosquitto-anonymous, acme-expiring. Second batch built: wifischedule, vnstat, hd-idle, keepalived, lldpd, nlbwmon (finding stats-db-in-ram). usteer, DAWN and openNDS are built (idle state only on a VM; see CHANGELOG). Extended `net_diag action=usage src=<client>` (per-protocol breakdown) is built and fixture-tested against nlbwmon's documented columns, not a real database. The five prompts (3.8) are built.

- **Ships.** usteer, DAWN, wifischedule, openNDS, nlbwmon (extending `net_diag action=usage`), vnStat, lldpd, Samba
  and ksmbd, Transmission, MiniDLNA, aria2, hd-idle, NUT, acme, Mosquitto, keepalived and Tor.
- **Prompts** (3.8) for the common setups, built only from existing tools: `block-ads`, `multi-wan`,
  `vpn-policy-routing`, `expose-service-safely` and `remote-access`.

### 9.6 Wave 4 (best effort): proxy and circumvention stacks

**Status (unreleased):** L1 status adapters for OpenClash, zapret, v2rayA, passwall, passwall2, nikki, youtubeUnblock and homeproxy are built (`adapter_wave4.go`), table-driven and fixture-tested. Checked 2026-11-05 against each project's default config and init scripts (not run): passwall2 has no `dns_mode` (now `remote_dns_protocol`) and nikki's nft table `nikki` is now read; youtubeUnblock was read from the `openwrt` branch of its repository (its chain lives in `inet fw4`, not a table of its own). `net_diag action=dns_path` names the process behind a dnsmasq upstream no add-on claims (read from /proc), so these stacks need no port table; they have no findings.

- **Ships.** Status-only adapters, in order of GitHub stars: OpenClash, zapret, v2rayA (official feed), passwall and
  passwall2, nikki, youtubeUnblock and homeproxy. They hold the most credentials and change the fastest: node links
  never print, node names are untrusted text, and an adapter is dropped rather than kept broken. Each feeds the DNS
  path and the mark map.

### 9.7 Verified on a real router

**Status (unreleased):** eight passes done (see CHANGELOG). Waves 1 to 3 ran against real packages on the 24.10.8 (opkg) and 25.12.6 (apk) x86 VMs, with running banIP, adblock, adblock-fast, pbr, ddns and UPnP states captured; the GL-MT6000 (25.12.6) answered read-only for podkop, tailscale, AdGuard Home, ttyd, samba4, collectd, nlbwmon, tor, transmission and lldpd, and the doctor and audit ran there. usteer and DAWN were seen with a peer (two VMs with hwsim radios), from the older host only. travelmate was associated on both VMs and its adapter now reads the runtime file. The ZeroTier states `OK` and `ACCESS_DENIED` were captured with a local controller, NetBird status from a connected container peer. Open: the NetBird package connected on OpenWrt (the 0.59.13 client failed to dial on the 24.10 VM), and the wave 4 proxies other than podkop. The README add-on table now names where each adapter was verified, with the add-on version for the ones seen on the 25.12.6 VM.

- **Ships.** Every official-feed add-on from waves 1 to 3 stays installed on the verification router (GL-MT6000, 1 GB
  RAM, 25.12). Each has a rig class:
  - **always on**: passive or self-contained add-ons;
  - **test window**: add-ons that take over DNS, routing or a radio, enabled one at a time and restored by snapshot
    and rollback;
  - **extra hardware**: a second WAN, a second AP, a UPS, a USB disk or a cloud account. These say "fixture-tested",
    not "verified", until the hardware is there.

  CI's real-target job installs each wave's packages in the 24.10 and 25.12 rootfs containers and checks detection
  and config parsing.
- **Done when.** The README add-on table lists, per adapter, the add-on version checked and where it was verified.
  `CONTRIBUTING.md` gains "Adding an adapter" with a template and this checklist.

### 9.8 Diagnostic tools

**Status (unreleased):** `throughput` and `capture` are built and fixture-tested (filter allow-list, caps, packet-cap ending, missing binary, presets). Run through the stdio bridge on the 25.12.6 VM against real iperf3 (both directions to a server in a network namespace) and tcpdump 4.99 (summary, `port 53` and `tcp and port 5201` filters, the packet cap, a refused `tcp[13]` filter); that run showed DNS replies counted as "other", now fixed. Not seen: a capture on a wireless interface or a slow link. They are offered by name at call time, not hidden from the schema when the binary is absent.

- **Problem.** iperf3 and tcpdump are in the measured top 100 of every branch that has room for add-ons, and owners
  install them to answer "is it the Wi-Fi or the WAN" and "what is this device doing". Today the agent needs `exec`
  for both.
- **Ships.** `net_diag` modes offered only when the binary is installed: `throughput` (iperf3, at most 10 s,
  open-world) and `capture` (tcpdump capped by time and packets, returned as a summary: top talkers, protocols, DNS
  names, resets). The filter is checked against an allow-list of BPF primitives. A raw pcap never enters the
  transcript. Each mode has its own grant scope; capture reads other people's traffic.
- **Done when.** Mutation tests cover the filter allow-list and the caps, and an e2e test shows a capture ends at its
  packet cap.

---

## Milestone 10: Small routers (v2.0 prep)

openwrt-mcp was verified on a 1 GB arm64 router. Most OpenWrt routers have 128 MB of RAM and 16 MB of NOR flash. Measured
at 1.5.0: the mipsle binary is 11.9 MB (2.8 MB compressed), the resident daemon uses 14.7 MB and each SSH session's bridge
3 MB of its own memory, and the audit log may take 32 MB of flash. The MCP SDK sets most of the binary (8.8 MB of 11.9);
unused tools cost flash, not RAM. So this milestone gives small routers a **runtime profile**, one binary for all, rather
than build-time editions, and puts a budget on every resource, like the catalogue budget of 3.5. It ships after
Milestone 9, so 10.1 measures the post-M9 binary. Design note: [`docs/resource-footprint.md`](docs/resource-footprint.md).

It is numbered 10 so that existing references keep their meaning; it ships before Milestone 6.

### 10.1 Footprint budget

- **Problem.** Nothing measures binary size, RAM or start-up cost, so growth is never a decision.
- **Ships.** Tests that fail above the measured stripped mipsle-softfloat size plus slack and above a start-up heap
  budget (`GODEBUG=inittrace=1`). The real-target CI job records VmRSS and VmHWM of the idle daemon, after the golden
  calls and of one bridge, and logs result bytes per golden call (as in 3.11). `system_status` shows daemon RSS and
  free overlay.
- **Done when.** Raising a limit needs a reason in the commit, and the README table is regenerated from CI output.

### 10.2 Lazy start-up

- **Problem.** Every bridge and `call` runs 105 package inits and allocates 1.3 MB, 1.08 MB of it ours: 48 package-level
  regexps that the bridge never uses.
- **Ships.** Regexps and other start-up work move behind `sync.OnceValue`; the bridge and `call` paths build no
  registry or schema; duplicate patterns are merged.
- **Done when.** Our start-up heap is under 100 KB, bridge memory drops by about 1 MB on the real target, and the suite
  is unchanged.

### 10.3 Memory limit

- **Ships.** `option memory_limit '<MiB>'` sets Go's soft memory limit in the daemon. Unset means today's behaviour.
- **Done when.** The heaviest bounded calls stay under a 16 MiB high-water mark with the limit set.

### 10.4 Optional HTTP listener

- **Ships.** `option listen ''` turns the loopback HTTP listener off. `status`, `doctor`, `connect` and the LuCI page
  show it.
- **Done when.** A config test covers the empty value, and the e2e suite passes over the socket alone.

### 10.5 On-demand daemon

- **Problem.** On a 128 MB router, 15 MB stays resident while no agent is connected, which is most of the time.
- **Ships.** `option idle_exit '<minutes>'` (`0`, resident, stays the default). The daemon stops through procd only
  with no session, no armed rollback, no held request (8.2), HTTP off, and idle time passed. A bridge or `call` that
  finds no socket starts it and waits with the existing dial retry. Boot still starts it once, so an armed rollback
  survives a reboot.
- **Done when.** A test shows that each keep-alive condition alone keeps the daemon up, a mutation run covers the list,
  and idle RAM is zero and cold-start latency on MIPS is measured on a real target.

### 10.6 The `small` profile and an install fit check

- **Problem.** `audit_max_mb` defaults to 16 with one rotated copy, sized for eMMC: up to 32 MB on a 16 MB flash. The
  installer never checks that the router has room.
- **Ships.**
  - When `audit_max_mb` is unset, its default is clamped to 1/32 of the overlay (a fix for everyone).
  - `option profile 'small'`: `idle_exit 5`, `listen ''`, `memory_limit 16`, `audit_max_mb 1`, `history_keep 3`,
    `toolsets 'diag config'`. Explicit options win.
  - The installers read RAM and free overlay, suggest `small` under 256 MB, and refuse when the binary does not fit.
    `doctor` reports the fit.
- **Done when.** The install tests cover fit and no-fit, and the e2e suite runs under `small` on a class-B router or with
  emulated limits.

### 10.7 Operator toolset cap

- **Ships.** `option toolsets` caps the catalogue for every client, intersected with the client's `--toolset`. Core
  (`system_status`, `mfa_unlock`) is always listed. It is static configuration, so 5.4 holds: the catalogue is fixed
  per session and never depends on grants.
- **Done when.** The toolset partition test passes, and the catalogue size under `small` is measured.

### 10.8 Compaction without loss

- **Problem.** About 250–300 lines repeat existing helpers. The worst is the armed-write sequence, written five times
  (`uci_apply`, `restore`, `pkg_config_resolve`, both WireGuard writers), which is principle 4's risk.
- **Ships.** Refactors with no change in behaviour: one armed-write path, `runDiag` on `runStatus`, one wireless and
  neighbour query, one string cutter, standard-library replacements. The small fixes found on the way (one secret
  walker for audit and output, fsync on all atomic writes, UTF-8-safe cuts) are separate commits with a failing test first.
- **Done when.** Golden calls, contract and mutation suites are unchanged, and each item reports its line and size change.

### 10.9 Structured output stays budget-neutral

- **Ships.** A constraint on 5.5: `outputSchema` counts in the catalogue budget, the compact text stays in `content`,
  and `structuredContent` goes only to clients that negotiate it.
- **Done when.** Result bytes per golden call do not grow for text-only clients.

---

## Milestone 6: Operate (planned as v2.0; what is done ships in 1.9.1)

Starts with a design note in `docs/`, because approval interacts with policies and the second factor.

Milestone 8 builds the pieces that 6.1 and 6.2 start from: the request record, the LuCI approve button and the first
part of the deny floor.

### 6.1 Per-call approval

**Status (unreleased): built** (`callapproval.go`, design note [`docs/per-call-approval.md`](docs/per-call-approval.md)): `approve_tools` and `approve_scopes` in a policy, one-shot tokens bound to the raw arguments in the request store (`kind=call`), chat approval of one exact call (a code from the authenticator for tools behind a second factor), held calls, `pending` with a retry, rpcd `decide` and `openwrt-mcp approve|deny <id>`. Mutation-checked (14 mutants killed). LuCI page and Overview widget show a call request as its own card (one Allow button, the arguments, no grant controls; smoke-tested with node); the push hook payload carries `kind`; `policies` lists `approve`. Run on an OpenWrt 25.12 VM (x86-64): `pending` then `openwrt-mcp approve` from another process then the retry ran and the next identical call was pending again; a held call released by a real `ubus call openwrt-mcp decide` that carried `breadth` and `duration`, with no grant written; a floor refusal opened no card. Not run on hardware, in the LuCI page of a real browser, or with a real chat client.

- **Problem.** The TOTP window approves everything the client's grants allow for its whole duration. There is no
  way to say "this one `exec`, with these arguments, yes".
- **Ships.**
  - Policies can mark a tool or scope `approve`.
  - **Elicitation first.** For clients that negotiate it (protocol 2026-07-28, multi round-trip requests), a matching
    call returns `input_required`. The client asks the human, whom the model cannot answer for. The TOTP prompt of
    MFA-gated tools moves to the same mechanism.
  - **Out of band** for high-risk scopes, and for clients without elicitation:
    - a matching call returns `pending` with an id at once, without blocking;
    - the operator decides with `openwrt-mcp approve|deny <id>`, a LuCI button, or a webhook for external
      notifiers;
    - the agent retries the identical call to consume the approval.
  - The pending record is bound to a hash of the canonical arguments. It is used once, and it expires.
  - **No new PIN.** Where a second factor is wanted, the existing TOTP factor and its limiter (1.5) are reused.
    Another hashed secret would add storage and recovery paths without adding a factor.
- **Done when.**
  - A test proves an approval is consumed exactly once under concurrent identical calls.
  - A changed argument does not match.
  - An expired approval is refused.
  - Elicitation and out-of-band produce the same audit record.
- **Precedent.** ha-mcp's Tool Security Policies (approval gating, decision announcements) and its fix for
  approvals consumed twice by concurrent calls.

### 6.2 Argument predicates and a deny floor

**Status (unreleased):** predicates built (`rules.go`: `config rule`, eq/in/regex/exists/when, deny and only, any-refusal-wins), on `uci_apply`; the deny floor came with 8.1. Rules for `ubus_call` and `exec` built (`option tool`, `arg`; busybox applets judged too). 3.7's warning is a gate with `option deny_shell_exec '1'` (off by default). Fixture-tested; run on an OpenWrt 25.12 VM (all three) and on a GL-MT6000 (`ubus_call system.info` and `exec rm -rf` refused, plain `rm` allowed); `deny_shell_exec` on the VM only.

- **Problem.** Scope globs limit which names a call touches, never which values it writes.
- **Ships.** Rules can match on argument values: `eq`, `in`, `regex`, `exists`. Examples:
  - `wireless.*.disabled` only `0` or `1`;
  - never `dropbear.*.PasswordAuth=on`;
  - never zone input `ACCEPT` on WAN.

  A built-in deny floor applies that no grant can lift. It extends today's guard against writing the policy
  config, and can turn 3.7's warning into a gate. The semantics for combining several rules are defined up front
  and covered by mutation tests.
- **Precedent.** ha-mcp had to rework AND-within-a-rule into ANY-match after release. Getting this right first is
  cheaper.

### 6.3 Per-device access control

**Status (unreleased): built** (`clientaccess.go`) as its own tool `client_access` (block, schedule, allow), not as `network_clients action=`, so the read tool stays read-only. Golden and mutation tests pass; run on a 25.12.6 VM (fw4 rejects `weekdays` as a list, fixed; nft shows the split window), not on hardware. Rules match TCP and UDP only (fw4 default), so ICMP still passes. `action=kick` (`hostapd del_client`) built as scope `kick.<mac>`; fixture-tested, run on a 25.12 VM and on a GL-MT6000 (the client came back about a minute later). `block` and `schedule` were not run on a real router.

- **Ships.** `network_clients action=block|allow|schedule` for one device:
  - block or pause its internet access;
  - allow only within time windows ("no internet after 22:00").

  Each action compiles to fw4 rules (`src_mac`, `start_time`, `weekdays`) and goes through the normal
  rollback-armed apply. The scope is `client.<mac>`. Kicking a Wi-Fi client (`hostapd del_client`) is a separate
  write scope.
- **Done when.** Golden tests show the generated rules for each action, and a mutation test shows a block cannot
  leak to another MAC.

### 6.4 Upgrade planner

**Status (unreleased): within a release built** (`upgradeplan.go`): a simulated `pkg_change upgrade` appends versions, reboot need, init scripts, `/etc` files and local changes. Fixture-tested, not run on a real upgrade. **Across releases built** (`sysupgradeplan.go`, `sysupgrade action=plan`): added packages, `owut check` output, changed `/etc` files not on the keep list; run on a 25.12.6 VM, not on hardware (owut could not reach the server there). It does not itself check each package against the target release or preview the Attended Sysupgrade request body: it shows the list and owut's verdict.

- **Ships.**
  - **Within a release.** `pkg_change upgrade` in simulate mode reports:
    - version changes;
    - kernel or kmod changes, which mean a reboot;
    - services that will restart;
    - predicted conffiles;
    - files the package would overwrite that were changed or replaced locally, such as self-built binaries.
  - **Across releases.** `sysupgrade action=plan` lists the user-installed packages (world minus defaults). It
    checks which exist in the target release, previews the Attended Sysupgrade request, and lists config files at
    risk.
  - Flashing stays manual (see Non-goals).
- **Precedent.** "Lost my packages after sysupgrade" is one of the oldest recurring OpenWrt forum topics.

### 6.5 Managed files

**Status (unreleased): typed kinds built** (`managedfile.go`): crontab, dnsmasq.d, hosts, sysupgrade.conf with validators, atomic write keeping mode and owner, history (2.4), masking, symlink refusal and a read-back. The generic path-glob scope is built (`kind=path`, empty until the owner lists `managed_path` globs) with a fuzzed canonicaliser and the deny floor; fixture-tested. Run on a 25.12.6 VM (dnsmasq reads `/etc/dnsmasq.d` only once `dhcp.@dnsmasq[0].confdir` is set, so a write says so); `kind=path` (read, write with diff, history, restore, a path outside the globs and `/etc/passwd` refused) also on a GL-MT6000; the typed kinds not on hardware.

- **Problem.** Anything outside UCI needs `exec`, which is a root shell. That includes crontabs, `dnsmasq.d`
  snippets, `sysupgrade.conf`, hosts files and block lists. It is the main reason operators grant more than they
  want to. Generic file tools are also the riskiest kind: path traversal is a large share of 2026 MCP CVEs.
- **Ships.**
  - **Typed kinds first**: crontab, `dnsmasq.d/*.conf`, hosts files and `sysupgrade.conf`. Each kind has a
    validator (`sh -n`, the crontab format, the dnsmasq syntax) and a service hook after the write (for example a
    cron restart).
  - A generic path-glob scope exists, but is **empty by default**.
  - Every path is canonicalised before the policy check (symlinks resolved, `..` rejected, no-follow opens), and
    the checker is fuzzed.
  - Atomic writes that keep mode and owner.
  - A history snapshot (2.4).
  - Output redaction (1.1).
  - A deny floor covering `/etc/shadow`, private keys, `/etc/config/openwrt-mcp` and `/etc/openwrt-mcp/`.
- **Depends on.** 1.1, 2.4 and 6.2. It ships only once they exist.
- **Precedent.** ha-mcp's managed YAML editing with an allow-list and a deny floor; path-traversal CVEs in other MCP
  servers.

### 6.6 Interactive views

**Status (unreleased): built** (`apps.go`, `apps/view.html`): the three views, double opt-in (`option apps '1'` and a client that declares the extension). Browser-harness tested, not run in a real MCP Apps host.

- **Ships.** Opt-in MCP Apps views for the client table, the security audit and pending approvals. Text stays the
  default, and nothing opens unless the client asks for it.
- **Precedent.** serena's users asked for its dashboard *not* to open by default.

### 6.7 Security review of the whole code

Added when this milestone was planned as 2.0.0; released in 1.9.1. This project is root on a network device.

- **Ships.** A review of every code path that reaches the router or the owner's decisions, written up as findings with a fix or an accepted-risk note each:
  - the policy gate end to end (`authorise`, floor, rules, approval, MFA) and the order they run in;
  - every write path (`uci_apply`, `managed_file`, `pkg_change`, `sysupgrade`, `wg_*`, `client_access`, `exec`, `ubus_call`) against the deny floor and `SECURITY.md`;
  - the state and secret files (modes, atomic writes, symlinks), the request mirror and the rpcd plugin as a second writer;
  - the transports (stdio bridge, loopback HTTP, MCP Apps pages) and output masking;
  - `install.sh`, `install-router.sh`, the LuCI files, and the dependency set.
- **Method.** The threat model of 1.3 as the checklist, `go vet` and `govulncheck`, fuzz targets for every parser of agent-supplied text, and a second reader with no part in writing the code under review.
- **Done when.** Findings are fixed with a failing test first, or recorded in `SECURITY.md` as accepted with the reason; the review notes live in `docs/`.

---

## Milestone 7: Scale and ground truth (v2.x)

### 7.1 Real-target end-to-end tests

- **Problem.** `fake_test.go` cannot judge real `uci`, `ubus`, `apk` and `fw4` output, reload behaviour or a
  rollback restore.
- **Ships.** CI boots the OpenWrt 25.12 x86-64 rootfs in a container or QEMU, then runs the e2e client against
  it. The image version is pinned and bumped by a dependency bot. A 24.10 image covers 5.1. Fakes stay for fast
  unit tests.
- **Precedent.** A pinned real-system container that became ha-mcp's main safety net.

### 7.2 Agent acceptance stories

- **Ships.** Scripted tasks run by an agent against 7.1 and scored on outcome, tool choice and token use. Example
  tasks:
  - add a static lease, verify it, roll it back;
  - open and then close a port;
  - add and remove a WireGuard peer.

  This extends `tests/mcp_eval` and 3.11.
- **Precedent.** ha-mcp's UAT/BAT acceptance framework.

### 7.3 Several routers

- **Problem.** Many OpenWrt homes run a main router and dumb access points. "Several instances" is a top request
  in other servers' trackers (ida-pro-mcp, chrome-devtools-mcp, and per-call profile and region in awslabs/mcp).
- **Ships.** `openwrt-mcp hub` on the operator's machine. It multiplexes several SSH stdio sessions behind one MCP
  server, and calls take a `router` argument. Reads may fan out across routers; writes always target exactly one.
  Policy and audit stay on each router.

### 7.4 Events

- **Ships.** MCP resource subscriptions on router events: a new device joined, WAN down, a WireGuard handshake, a
  service crash. They are fed by `ubus listen` and hotplug into a bounded ring buffer.

### 7.5 Metrics history

*Moved into 9.4: luci-app-statistics is among the most installed add-ons.*

- **Ships.** `system_status history=24h` reads collectd RRD data when luci-app-statistics is installed: load,
  temperature, traffic.

### 7.6 VLAN view

**Status (unreleased): built** as `uci_get view=vlan_matrix` (`vlanview.go`), with the mistakes it can see listed under the table; run on a 25.12.6 VM against staged `bridge-vlan` sections, not on a DSA switch.

- **Ships.** `uci_get view=vlan_matrix`: a port × VLAN table built from `bridge-vlan` sections, for DSA setups.

### 7.7 Bufferbloat and SQM

**Status (unreleased): built** as `net_diag action=bufferbloat` and the `tune-sqm` prompt. Run on a 25.12.6 VM against a real iperf3 server behind a `tbf` queue, then behind `cake` (+48 ms grade B, then +0.5 ms grade A+). Not run over a real WAN or on a wireless link; BusyBox ping sends one packet a second, so 5 s of load gives 5 samples.

- **Ships.** A bounded latency-under-load test in `net_diag`. It is open-world, so it is annotated as such. A
  `tune-sqm` prompt then proposes cake settings through a `uci_apply` dry run.

---

## Later: delivery and operator experience

- **Update check.** *Built (unreleased):* `openwrt-mcp version --check` against GitHub releases and `install.sh upgrade`. `status` does not show it: the daemon never calls out on its own.
- **Packaging.** *Built (unreleased):* an `apk` package per architecture, attached to the release (`packaging/apk/`); checked on the 25.12.6 VM. Not done: a signed feed, so `apk add` from a URL needs `--allow-untrusted`.
- **LuCI control page.** Moved to Milestone 8. The read-only status page (*Services -> MCP Server*) ships
  today. The old rule here, that issuing grants stays on the command line, is replaced: a LuCI administrator is
  already root, and the protection against agents that the rule gave becomes the deny floor (8.1).
- **PR template.** A checklist with a red-first regression test, a `goldenCalls` entry and a mutation run for
  security rules.

Dropped from this list:

- **The `.mcpb` desktop bundle.** It would have to ship an SSH client, and desktop extensions have proven fragile
  on Windows. `connect` (3.2) covers Claude Desktop along with the other clients.
- **Windows hygiene tests.** They moved to 3.2.

---

## Non-goals

These are deliberately not planned, with the reason for each.

| Idea | Why not |
|---|---|
| Search-based tool discovery or call proxies | Pays off above about 50 tools. The catalog is about 6k tokens (measured, 3.5), and clients increasingly defer MCP tools behind their own tool search. Principle 1 keeps it small. |
| Hundreds of fine-grained tools with meta-tools | The large catalogs other servers carry need index and execute meta-tools. Modes on existing tools avoid that. |
| A code sandbox or custom-tool runner | `exec` already exists as the explicit, auditable escape hatch. A sandbox adds attack surface without being a real boundary. |
| OAuth / OIDC, internet-facing HTTP | The daemon is loopback-only behind SSH or a tunnel, by design: it is root on a network device. Remote access goes over the operator's own VPN (WireGuard, Tailscale). Revisit when there are repeated requests for web or phone clients, which need a public HTTPS endpoint. |
| Flashing firmware | `sysupgrade` validates and backs up, but never flashes. Flashing is the one action with no rollback. 6.4 plans the upgrade; a human runs it. |
| Localised tool output | An operator tool with technical output, and models read English best. Documentation translations are planned (5.11). |
| Build-time editions per tool | Unused code is never paged in, so removing every optional tool saves under 1 MB of compressed flash and almost no RAM, while each edition multiplies CI, releases and support. Runtime profiles do the job (10.6, 10.7). |
| UPX or self-decompressing binaries | Each process decompresses into its own memory, so the daemon and bridges stop sharing pages and RAM use goes up. Overlay filesystems already compress. |
| Replacing the MCP SDK with an in-house layer | Would save 4–5 MB raw (measured floor 8.8 MB vs about 4 MB), but loses spec tracking (elicitation, progress, tasks, structured output) and principle 9. Revisit if class-B users report it does not fit after Milestone 10. |
| A separate tiny bridge binary | Adds flash. Its gain, about 2 MB per session, is mostly what 10.2 gets. |
| Removing explicit `false` hints and `additionalProperties` | 1–2 KB of the catalogue, through an SDK compatibility switch that may go away. Strict clients rely on `additionalProperties`. |

## Open questions

- 2.4: snapshot size on small-flash devices. UCI is small, but package config snapshots may not be. Should
  history move to RAM with a size cap on low-flash boards?
  *Answered by 10.6: no. History stays on flash, so it survives a reboot, capped by `history_keep`; the `small`
  profile sets 3, and the audit log, the larger risk, gets an overlay-sized default.*
- 3.6: should `wg_new_client` also offer a one-time LuCI download link, or are a file on the router and the
  operator's own terminal enough?
- 5.1: how far should support for derived firmware go? Vendor firmware can patch `uci`, `fw4` or rpcd. Should
  the line be "OpenWrt 24.10+ userland", tested in CI, with anything else best effort?
  *Answered in 1.5: yes. The README says 25.12 and 24.10 are supported; derived firmware is best effort.*
- 7.1: container rootfs or full QEMU image. The container cannot exercise netifd and wireless, while QEMU is
  slower in CI.
- 7.3: should the hub hold SSH sessions open, or connect per call? Open sessions are faster, but they hide router
  reboots (5.6).
- 8.2: is a 60-second hold safe with every client's tool timeout, or should `connect` also write a matching client
  timeout?
- 8.3: does rpcd pass the LuCI user name to an exec plugin? If it does, the audit actor is `luci:<user>`, not
  `luci`.

Answered since the first version of this roadmap:

- *Should the server hide tools from clients that never refresh their catalog?* No. See 5.4.
- *Should a pending approval be possible inside the MCP session?* Yes, through elicitation, without a PIN. See 6.1.

Feedback and proposals are welcome as issues. See [CONTRIBUTING.md](CONTRIBUTING.md).
