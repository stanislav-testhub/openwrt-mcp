package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// request_access puts everything a task will need on one card before the first call, so the owner
// answers once. The client lists the calls it is about to make, not the names of permissions: the
// server derives those with the functions the real calls go through, so what is approved is what the
// calls need. It waits for nothing and grants nothing, and it asks for nothing a refused call would
// not have asked for.

const maxAccessWants = maxCardItems

// callParser reads the arguments of one tool: the typed input, and the scopes the call needs.
type callParser func(json.RawMessage) (in any, scopes []string, err error)

type wantedCall struct {
	Tool      string         `json:"tool" jsonschema:"tool name"`
	Arguments map[string]any `json:"arguments,omitempty" jsonschema:"as in the real call"`
}

type requestAccessIn struct {
	Calls []wantedCall `json:"calls,omitempty" jsonschema:"every gated call of the task, exactly as you will make it"`
	Wants []string     `json:"wants,omitempty" jsonschema:"when arguments are not known yet: 'tool scope scope', e.g. 'uci_apply network.vpn*'. Not for exec"`
}

func (in requestAccessIn) validate() error {
	if n := len(in.Calls) + len(in.Wants); n < 1 || n > maxAccessWants {
		return invalid("give 1 to %d calls and wants, got %d", maxAccessWants, n)
	}
	return nil
}

// accessScope is what a scope looks like: the characters real scopes use, nothing a card could be
// made to render as markup or a line break.
var accessScope = lazyRegexp(`^[A-Za-z0-9_.*@\[\]:/-]{1,200}$`)

// wantItem turns "tool scope scope" into an item, or says why no call could use it.
func wantItem(w string) (RequestItem, error) {
	f := strings.Fields(w)
	if len(f) == 0 {
		return RequestItem{}, invalid("an empty entry in wants")
	}
	tool, scopes := f[0], f[1:]
	if !slices.Contains(allToolNames, tool) || ungatedTools[tool] {
		return RequestItem{}, invalid("%q is not a tool that needs a grant", tool)
	}
	for _, sc := range scopes {
		if !accessScope.MatchString(sc) {
			return RequestItem{}, invalid("scope %q has characters a scope never has", truncate(sc, 80))
		}
		if !scopeFitsTool(tool, sc) {
			return RequestItem{}, invalid("no %s call has the scope %q: it is %s", tool, sc, scopeHints[tool])
		}
	}
	if isRootCall(tool, scopes) {
		return RequestItem{}, invalid("%s %s is a root shell, which is asked for as the exact call: put it in calls", tool, strings.Join(scopes, " "))
	}
	if tool == "uci_apply" {
		// A section is no use without its options, and naming it says as much.
		for _, sc := range slices.Clone(scopes) {
			if strings.Count(sc, ".") == 1 && !strings.HasSuffix(sc, "*") {
				scopes = append(scopes, sc+".*")
			}
		}
	}
	return RequestItem{Tool: tool, Scope: orStar(strings.Join(scopes, " "))}, nil
}

// scopeFitsTool reports whether some call of tool could have a scope that sc covers, for the tools
// whose scope starts or ends with an action.
func scopeFitsTool(tool, sc string) bool {
	if strings.HasPrefix(sc, "*") {
		return true
	}
	head, tail, dotted := strings.Cut(sc, ".")
	switch tool {
	case "service_control":
		return dotted && tail != "" || strings.HasSuffix(sc, "*")
	case "pkg_change":
		return slices.Contains([]string{"add", "del", "upgrade"}, head) || strings.Contains(head, "*")
	case "managed_file":
		return dotted && fileKinds[head] != nil
	}
	return true
}

// callItem reads one coming call the way the call itself would be read, and returns what it lacks.
// note is set instead when there is nothing to ask for.
func (s *Server) callItem(ctx context.Context, client string, c wantedCall, now time.Time) (item RequestItem, note string, err error) {
	if ungatedTools[c.Tool] || settlesOwnApply[c.Tool] {
		return item, "needs no permission", nil
	}
	parse, ok := s.parsers.Load(c.Tool)
	if !ok {
		return item, "", invalid("no tool %q", truncate(sanitizeText(c.Tool), 40))
	}
	if c.Arguments == nil {
		c.Arguments = map[string]any{}
	}
	raw, err := json.Marshal(c.Arguments)
	if err != nil {
		return item, "", err
	}
	in, scopes, err := parse.(callParser)(raw)
	if err != nil {
		return item, "", err
	}
	if reason := s.neverAllowed(ctx, client, c.Tool, scopes, in); reason != "" {
		return item, "", fmt.Errorf("%s", reason)
	}
	cfg := s.cfg()
	bind := callBind(c.Tool, in)
	missing := cfg.missingScopes(client, c.Tool, scopes, now)
	if len(missing) == 0 || cfg.callPolicy(client, c.Tool, bind, now) != nil {
		return item, "already allowed", nil
	}
	item, refusal := newRequestItem(c.Tool, strings.Join(missing, " "), in, any(c.Arguments), cfg.RedactExtra)
	if refusal != "" {
		return item, "", fmt.Errorf("%s", refusal)
	}
	return item, "", nil
}

// missingScopes are the scopes of a call that no live grant covers; a call without scopes and with no
// grant of its tool misses "*".
func (c *Config) missingScopes(client, tool string, scopes []string, now time.Time) []string {
	if len(scopes) == 0 {
		if c.coversItem(client, RequestItem{Tool: tool}, now) {
			return nil
		}
		return []string{"*"}
	}
	var out []string
	for _, sc := range scopes {
		if !c.coversItem(client, RequestItem{Tool: tool, Scope: sc}, now) {
			out = append(out, sc)
		}
	}
	return out
}

func (s *Server) requestAccess(ctx context.Context, client string, in requestAccessIn, now time.Time) (string, string, error) {
	var items []RequestItem
	var lines, bad []string
	add := func(label string, it RequestItem, note string, err error) {
		switch {
		case err != nil:
			bad = append(bad, label+": "+err.Error())
		case note != "":
			lines = append(lines, label+": "+note)
		default:
			items = append(items, it)
			lines = append(lines, label+": on the card")
		}
	}
	for i, c := range in.Calls {
		it, note, err := s.callItem(ctx, client, c, now)
		label := fmt.Sprintf("%d. %s", i+1, truncate(sanitizeText(c.Tool), 40))
		if it.Tool != "" {
			label += " " + truncate(it.label(), 120)
		}
		add(label, it, note, err)
	}
	for _, w := range in.Wants {
		it, err := wantItem(w)
		note := ""
		if err == nil && s.cfg().coversItem(client, it, now) {
			note = "already allowed"
		}
		add(truncate(sanitizeText(w), 120), it, note, err)
	}
	// One bad entry stops the whole list: a card without it would be answered, and then a second one
	// would follow for the corrected call.
	if len(bad) > 0 {
		return "", "", invalid("nothing was asked: correct these and send the whole list again\n%s", strings.Join(bad, "\n"))
	}
	if len(items) == 0 {
		return "Nothing to ask for.\n" + strings.Join(lines, "\n"), "nothing to ask for", nil
	}
	req, ok := s.requests.OpenItems(now, s.cfg().RequestTTL, client, items)
	if !ok {
		return "", "", fmt.Errorf("not asked: the request would hold more than %d permissions, or too many requests were made; ask the operator to answer the open one in LuCI first", maxCardItems)
	}
	n, root := len(req.Items), req.rootItems()
	head := fmt.Sprintf("Request %s is open for %d min and lists %d permission(s)", req.ID, max(1, int(req.Expires.Sub(now)/time.Minute)), n)
	if root > 0 {
		head += fmt.Sprintf(", %d of them root calls approved exactly as written", root)
	}
	head += ". Tell the operator once: LuCI → Services → MCP Server, one answer for the whole list."
	if s.cfg().RequestWait > 0 {
		head += " Then make the first call: it waits for the answer."
	} else {
		head += " Make the calls after the answer."
	}
	return head + "\n" + strings.Join(lines, "\n"), fmt.Sprintf("%d asked on request %s", len(items), req.ID), nil
}
