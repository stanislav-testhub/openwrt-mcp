# Design note: per-call approval (planned as 2.0, released in 1.9.1)

Status: built and tested (policy, store, gate, chat, rpcd `decide`, `approve|deny`); the LuCI page and widget have a card for it. Not run on a router. Roadmap entry: [6.1](../ROADMAP.md#61-per-call-approval).
Builds on [approve from the router](luci-approvals.md) (Milestone 8) and the second factor (1.5).

## What is missing

Milestone 8 answers "the client has **no grant** for this call": the call becomes a request, the owner widens the
policy (LuCI, CLI or the chat prompt of 8.9), the held call continues. After that, the grant covers every call in its
scope until it expires. The TOTP window (1.5) is the same shape: one unlock approves everything the grants allow for
its whole duration.

Neither can say "this one `exec`, with these arguments, yes". That is what 6.1 adds: a call that is **already
granted** is still stopped, shown to a human exactly as it will run, and runs only if that human says yes, once.

| | 8.2 / 8.9 request | 6.1 per-call approval |
|---|---|---|
| Trigger | no grant covers the call | a grant covers it, and the policy marks the tool or scope `approve` |
| Answer | writes a grant (scope, duration) | writes nothing; a one-shot token for this call |
| Bound to | client, tool, scope; a root call is bound to its arguments too, for as long as the grant lasts | client, tool, scope **and the hash of the canonical arguments** |
| Lives | `request_ttl` (1 h), grant lasts hours | `approval_ttl` (default 5 min), used once |

## Policy

Next to `mfa_tools` in a `config policy` section:

```
list approve_tools 'exec uci_apply'
list approve_scopes 'firewall.* network.wan'   # glob over the per-tool scope, as for grants
```

A call needs approval when its tool is in `approve_tools`, or when any of its scopes matches `approve_scopes`.
Empty is the default and changes nothing for existing configs. It composes with the rest in a fixed order:

1. validation, toolset profile, deny floor, `deny_shell_exec`, argument rules: refuse as today. **Approval never
   lifts a refusal**; a refused call does not open an approval card.
2. grant check (`authorise`): no grant still means a request (8.2).
3. `approve` check (new): the call stops here until approved.
4. MFA gate, in-flight slot, run.

`@all` and `permit_all` do not skip step 3: marking a tool `approve` is the owner's statement that a grant is not
enough.

## Decisions taken while building

- **Approval holds whichever policy grants the call.** `needsApproval` looks at every live policy of the client,
  not at the one `authorise` returned. A timed grant from a chat answer, or a second policy without `approve_*`,
  would otherwise lift the restriction. Same idea as the argument rules: any refusal wins.
- **The binding is the hash of the raw arguments, kept in memory.** The stored `args_hash` covers the redacted
  text, so two calls differing in a masked value would share it. The token is matched on `bind`, which is never
  written to the mirror or shown.
- **Chat approves one exact `exec`** (decision 1 below, taken). It writes no grant, so the 8.9 refusal of
  root-shell tools in chat does not apply. For a tool in `mfa_tools` the form asks for the authenticator code;
  it is checked by `MFAStore.Verify` (same failed-attempt limit and replay rule as `mfa_unlock`) and proves the
  second factor for that one call only, without opening the unlock window.
- **A separate input key** (`approve_call`) from the grant prompt (`approve`): a call can need both in turn, and a
  retry carries the earlier answer.
- **`decide` in rpcd** has its own branch for call requests: it writes nothing, whatever breadth or duration
  the page sends (before it, LuCI answered "already allowed by an existing grant"). `openwrt-mcp approve|deny
  <id>` is the same function and refuses a request for a grant, which `allow` answers.
- **The LuCI list must not close it.** `listRequests` marks an open request "allowed by policy" when a grant covers
  it; a call request is by definition covered, so it is skipped there (found by a test, it would never have shown).
- **`addTool` is generic**, so its body is compiled once per tool. The gate lives in `Server.gate`, a plain
  method; putting it inline cost 65 KB.

## Flow

The pending record is a `Request` of a new kind `call` in the existing `RequestStore`, so expiry, caps, rate limit,
mirror file, rpcd listing and audit are shared. Differences:

- the dedupe key includes the arguments hash, so two different `exec` calls are two cards;
- a decision does not write a grant: `allowed` is a token that the **next identical call consumes** (state
  `allowed` → `consumed`, under the store lock, as `Decide` already is for requests);
- a changed argument has a different hash and does not match; an expired token is refused; a second identical call
  after consumption opens a new request.

Three ways to answer, one decision record:

1. **Elicitation first.** For a client that negotiated it, the matching call returns an input-required result with
   the tool, the scopes and the masked arguments (the daemon's text, never agent-written, as 8.1 requires). Accept
   decides `allowed` and the same retry carries on and consumes it; decline decides `denied`. The mechanism already
   exists for 8.9 (`chatapprove.go`, `chatInputKey`); only the question and the "no duration" answer are new.
2. **Held call** (`request_wait` > 0, as 8.2): the call waits, the owner answers in LuCI or on the CLI, the call
   runs without a retry and says it was approved.
3. **Out of band, no hold** (`request_wait` 0, or a client that cannot wait): the call returns `pending` with the
   id at once. The operator runs `openwrt-mcp approve|deny <id>`, presses the LuCI button, or an external notifier
   (the existing push hook) points them there. The agent retries the identical call to consume the token.

Elicitation is relayed by the client: an agent that answers its own prompts approves itself. 8.9 already carries
that notice; for per-call approval the answer is also given a way to require more.

## Second factor

No new PIN: another hashed secret adds storage and recovery paths without adding a factor. Where a second factor is
wanted, the existing TOTP and its limiter (`MFAStore`, 1.5) are reused:

- tools in `mfa_tools` keep their `mfa_unlock` gate (step 4) after approval;
- for a **chat** answer on a call whose tool is in `mfa_tools`, the elicitation form has a `code` field that is
  checked with the same limiter. LuCI and the CLI need none: their user is already root (8.1 trust model).

## Audit

Every path records the same: `outcome` approved or denied, the request id, `via` one of `chat`, `luci`, `cli`, the
argument hash. The call's own audit line says it ran under approval `<id>`, as held calls do today
(`approvedNote`).

## Decisions for the owner

1. **Root shells in chat.** *Taken: allowed, with the code for tools behind a second factor.* 8.9 refuses to approve a root-shell tool from chat, because a chat answer widens a
   grant. A one-shot approval of one exact `exec` does not widen anything, and it is the main reason for the
   feature. Proposal: allowed in chat for `approve` calls, with the full masked argv on the card.
2. **`approve` on read tools.** Allowed (a `logread` of a sensitive file is a fair use), but the preset
   `@operator` does not set it; no preset does, so the default experience does not change.
3. **What makes this 2.0.0.** *Taken: Milestone 6 as a whole, plus a security review of all the code (ROADMAP
   6.7).* Per-call approval itself is additive; see *Compatibility*.

## Compatibility

Nothing above breaks a 1.x config: options default to empty, the audit line gains fields, `tools/list` is
unchanged (approval is a call-time answer, not a schema). If 2.0.0 is to be a major version, something has to
break on purpose; the open candidates, none decided:

- a preset that changes meaning (`@operator` already lost `kick` in 1.9.0): a major is the honest place to say so;
- retiring the pre-2025-06-18 protocol paths (structured output gating, 10.9);
- `request_wait` default (0 vs 300 s) once per-call approval exists.

## Done when

- Under 8 concurrent identical calls exactly one consumes a token (race test).
- A changed argument, another client and an expired token are each refused.
- Elicitation, held and out-of-band produce the same audit record.
- A mutation run covers: the approve check being skipped, the hash dropped from the key, consume not marking
  `consumed`, `@all` bypass.
- Every refusal before step 3 (floor, rules, deny) opens no card.
- `catalogueBudgetBytes` is unchanged.
