package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// What a request for grants asks for. An ordinary item is a tool on some scopes. A root item is one
// exact call: a grant for `exec rm` would let the client delete any file for as long as it lasts,
// so what the owner approves, and what the grant holds, is `rm /tmp/x` and nothing else.

const (
	maxCardItems   = 30
	maxItemScopes  = 200
	rootItemMax    = 4096 // a root call longer than this cannot be shown in full, so it is not asked for
	ordinaryArgMax = 2048 // the arguments of an ordinary item are context: the scopes are what is granted
	summaryMax     = 1000 // Request.Scope of a list, for the log and the push hooks; the page shows Items
)

type RequestItem struct {
	Tool  string `json:"tool"`
	Scope string `json:"scope"`
	Args  string `json:"args,omitempty"` // redacted; the whole call for a root item
	Root  bool   `json:"root,omitempty"`
	// Bind identifies the exact call of a root item (callBind). The rpcd plugin writes the grant from
	// the mirror file, so it is stored there; it is left out of what the page gets.
	Bind string `json:"bind,omitempty"`

	hash string // of the redacted arguments, for the request's args_hash
}

// label is what the item is for: the whole call for a root item, the scopes for an ordinary one.
func (it RequestItem) label() string {
	if it.Root && it.Args != "" {
		return it.Args
	}
	return orStar(it.Scope)
}

func (it RequestItem) scopes() []string {
	if f := strings.Fields(it.Scope); len(f) > 0 {
		return f
	}
	return []string{it.Scope}
}

// isRootCall reports whether a grant of tool on these scopes is as good as a root shell, or is a
// ubus call outside the read list: such a call is approved as that exact call.
func isRootCall(tool string, scopes []string) bool {
	switch tool {
	case "exec":
		return true
	case "ubus_call":
		return slices.ContainsFunc(scopes, func(s string) bool { return !matchAny(readonlyUbus, s) })
	}
	return len(shellEquivalentNames([]string{tool}, scopes)) > 0
}

// callBind identifies a call by its tool and arguments. The fields that only say how to run it, not
// what it does, are left out, so an approval covers the dry run and the real one.
func callBind(tool string, in any) string {
	switch v := in.(type) {
	case execIn:
		v.Timeout = 0
		in = v
	case uciApplyIn:
		v.DryRun, v.Timeout, v.ProbeWait, v.ExpectedRevisions = false, 0, 0, nil
		in = v
	case managedFileIn:
		v.DryRun = false
		in = v
	}
	b, err := json.Marshal(in) // struct fields in order, map keys sorted: the same call, the same bytes
	if err != nil {
		return "" // matches no grant
	}
	sum := sha256.Sum256(append([]byte(tool+"\x00"), b...))
	return hex.EncodeToString(sum[:])
}

// newRequestItem is what a refused call asks for. refusal says why it cannot be asked for: a root
// call that does not fit on a card would be approved unread.
func newRequestItem(tool, missing string, in, args any, extra []string) (RequestItem, string) {
	if !isRootCall(tool, strings.Fields(missing)) {
		text, hash := requestArgs(args, extra)
		return RequestItem{Tool: tool, Scope: missing, Args: text, hash: hash}, ""
	}
	text, hash := rootCallText(args, extra)
	if len(text) > rootItemMax {
		return RequestItem{}, fmt.Sprintf("denied: this %s call is too long to show the operator in full (%d bytes, the card holds %d); shorten it or split it",
			tool, len(text), rootItemMax)
	}
	bind := callBind(tool, in)
	if bind == "" {
		return RequestItem{}, "denied: this call cannot be written down exactly, so it cannot be approved"
	}
	return RequestItem{Tool: tool, Scope: missing, Args: text, Root: true, Bind: bind, hash: hash}, ""
}

// rootCallText is the call as the owner reads it: a command line for exec, the arguments as JSON
// for the rest; redacted, never cut, with every invisible character escaped.
func rootCallText(args any, extra []string) (text, hash string) {
	b, hash := redactedArgsJSON(args, extra)
	var v struct {
		Argv []string `json:"argv"`
	}
	if json.Unmarshal([]byte(b), &v) == nil && len(v.Argv) > 0 {
		words := make([]string, len(v.Argv))
		for i, w := range v.Argv {
			words[i] = commandWord(w)
		}
		return strings.Join(words, " "), hash
	}
	return escapeInvisible(b), hash
}

// commandWord shows one argument so that two different command lines never look the same: anything
// but plain characters is put in double quotes, with quotes, backslashes and invisibles escaped.
func commandWord(w string) string {
	plain := w != "" && !strings.ContainsFunc(w, func(r rune) bool {
		return !(r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune("_./:=@%+,-<>", r))
	})
	if plain {
		return w
	}
	return `"` + escapeInvisible(strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`).Replace(w)) + `"`
}

// mergeItems adds more to a card's list. The scopes of one ordinary tool are one item, a root call is
// an item of its own, and what the list already covers adds nothing. have is not changed.
func mergeItems(have, more []RequestItem) (out []RequestItem, added bool) {
	out = slices.Clone(have)
	for _, m := range more {
		i := slices.IndexFunc(out, func(h RequestItem) bool { return h.Tool == m.Tool && h.Bind == m.Bind })
		if i < 0 {
			out, added = append(out, m), true
			continue
		}
		if m.Bind != "" {
			continue // the same exact call
		}
		h := &out[i]
		var fresh []string
		scopes := h.scopes()
		for _, sc := range m.scopes() {
			if !toolScopeCovered(m.Tool, scopes, sc) {
				scopes, fresh = append(scopes, sc), append(fresh, sc)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		added = true
		if len(scopes) > maxItemScopes { // a list nobody reads: a second item makes the card's own cap bite
			out = append(out, m)
			continue
		}
		h.Scope = strings.Join(scopes, " ")
		if m.Args != "" && !strings.Contains(h.Args, m.Args) {
			if joined := strings.TrimPrefix(h.Args+"\n"+m.Args, "\n"); len(joined) <= ordinaryArgMax {
				h.Args = joined
			}
		}
	}
	return out, added
}

// setItems replaces the list and the summary fields that sum it up.
func (r *Request) setItems(items []RequestItem) {
	r.Items = items
	var tools, scopes []string
	for _, it := range items {
		if !slices.Contains(tools, it.Tool) {
			tools = append(tools, it.Tool)
		}
		if len(items) > 1 {
			scopes = append(scopes, it.label())
		}
	}
	r.Tool, r.Scope, r.Args = strings.Join(tools, ","), strings.Join(scopes, "; "), ""
	r.Scope = truncate(r.Scope, summaryMax)
	if len(items) == 1 {
		r.Scope, r.Args = items[0].Scope, items[0].Args
	}
}

func (r Request) rootItems() int {
	n := 0
	for _, it := range r.Items {
		if it.Root {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- what a grant covers

// authoriseCall is authorise for one call: a grant on its scopes, or a grant of exactly this call.
func (c *Config) authoriseCall(client, tool string, scopes []string, bind string, now time.Time) (*Policy, string, string) {
	p, reason, missing := c.authorise(client, tool, scopes, now)
	if p != nil || missing == "" {
		return p, reason, missing
	}
	if q := c.callPolicy(client, tool, bind, now); q != nil {
		if !q.takeToken(now) {
			return nil, fmt.Sprintf("rate limit: policy for %q allows %d calls/min to %s", client, q.MaxPerMin, tool), ""
		}
		return q, "", ""
	}
	return nil, reason, missing
}

// callPolicy is a live grant of exactly this call, or nil.
func (c *Config) callPolicy(client, tool, bind string, now time.Time) *Policy {
	if bind == "" || c.loadErr != "" {
		return nil
	}
	for _, p := range c.Policies {
		if p.Enabled && p.Client == client && contains(p.Tools, tool) && (p.Expires.IsZero() || !now.After(p.Expires)) &&
			contains(p.Calls, bind) {
			return p
		}
	}
	return nil
}

// coversItem reports whether the client's grants already cover an item. Unlike authorise it takes no
// rate token: it is asked about a card, not about a call.
func (c *Config) coversItem(client string, it RequestItem, now time.Time) bool {
	if c.callPolicy(client, it.Tool, it.Bind, now) != nil {
		return true
	}
	for _, sc := range it.scopes() {
		if !slices.ContainsFunc(c.Policies, func(p *Policy) bool {
			return p.Enabled && p.Client == client && len(p.Calls) == 0 && contains(p.Tools, it.Tool) &&
				(p.Expires.IsZero() || !now.After(p.Expires)) && (sc == "" || toolScopeCovered(it.Tool, p.Scopes, sc))
		}) {
			return false
		}
	}
	return c.loadErr == ""
}

// callLine is a root item as the policy file keeps it: the hash that is checked, then the text for
// people. The value sits in single quotes in the file, so a quote is written like any other escape.
func callLine(it RequestItem) string {
	return it.Bind + " " + it.Tool + " " + strings.ReplaceAll(it.Args, "'", `\u0027`)
}

// parseCallLines splits `list calls` values into hashes and texts. A line without a hash would grant
// nothing while looking like a grant, so it stops the file from loading, like any broken policy.
func parseCallLines(lines []string) (binds, texts []string, err error) {
	for _, l := range lines {
		h, text, _ := strings.Cut(l, " ")
		if b, err := hex.DecodeString(h); err != nil || len(b) != sha256.Size {
			return nil, nil, fmt.Errorf("bad 'calls' entry %q: it starts with the hash of one approved call", truncate(l, 80))
		}
		binds, texts = append(binds, strings.ToLower(h)), append(texts, text)
	}
	return binds, texts, nil
}
