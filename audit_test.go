package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRedaction(t *testing.T) {
	in := map[string]any{
		"password":  "hunter2",
		"wifi_psk":  "correct-horse",
		"wgkey":     "abc123",
		"api_key":   "sk-secret",
		"keyId":     "id-42",       // must survive: it is an identifier, not a secret
		"publicKey": "ssh-ed25519", // must survive
		"ipaddr":    "192.168.1.1",
		"nested":    map[string]any{"secret": "shh", "name": "lan"},
		"list":      []any{map[string]any{"passphrase": "open sesame"}},
	}
	out, _ := json.Marshal(redact(in))
	s := string(out)

	for _, leaked := range []string{"hunter2", "correct-horse", "abc123", "sk-secret", "shh", "open sesame"} {
		if strings.Contains(s, leaked) {
			t.Errorf("secret %q leaked into the audit record: %s", leaked, s)
		}
	}
	for _, kept := range []string{"id-42", "ssh-ed25519", "192.168.1.1", "lan"} {
		if !strings.Contains(s, kept) {
			t.Errorf("non-secret %q was redacted, making the log useless: %s", kept, s)
		}
	}
}

func TestAuditWritesJSONLAndRedacts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	a := NewAuditor(p, 16)
	a.Record(AuditEvent{
		Time: nowISO(), Client: "claude-code", Tool: "ubus_call", Scope: "network.status",
		Args: map[string]any{"password": "hunter2", "object": "network"}, Outcome: OutcomeDenied,
		Error: "denied: no policy grants ubus_call",
	})

	raw := readFile(t, p)
	if strings.Contains(raw, "hunter2") {
		t.Fatal("recorder failed to redact before writing")
	}
	var ev AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &ev); err != nil {
		t.Fatalf("audit line is not valid JSON: %v\n%s", err, raw)
	}
	// DENIED must be distinguishable from ERROR: "we said no" is not "it broke".
	if ev.Outcome != OutcomeDenied {
		t.Errorf("outcome = %q, want DENIED", ev.Outcome)
	}
	if ev.Client != "claude-code" || ev.Tool != "ubus_call" {
		t.Errorf("attribution lost: %+v", ev)
	}
}

func TestAuditNeverPanicsOnBadPath(t *testing.T) {
	// Auditing must not be able to break the request path it is auditing.
	a := NewAuditor("/proc/nonexistent/cannot/write/audit.jsonl", 16)
	a.Record(AuditEvent{Time: nowISO(), Client: "x", Outcome: OutcomeOK})
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 3); got != "abc…" {
		t.Errorf("truncate = %q", got)
	}
	if got := truncate("ab", 5); got != "ab" {
		t.Errorf("truncate should leave short strings alone, got %q", got)
	}
}

// A cut inside a multi-byte character must back up to its start, not leave invalid UTF-8 in the
// audit log (and in the push hook and the request record, which truncate the same way).
func TestTruncateKeepsUTF8Valid(t *testing.T) {
	for n := 0; n <= 9; n++ {
		got := truncate("яблоко€語", n)
		if !utf8.ValidString(got) {
			t.Errorf("truncate(.., %d) = %q is not valid UTF-8", n, got)
		}
		if len(strings.TrimSuffix(got, "…")) > n {
			t.Errorf("truncate(.., %d) kept %d bytes", n, len(strings.TrimSuffix(got, "…")))
		}
	}
}

// The audit log, a request card (and so the push payload and chat prompt built from it) must hide
// what the output masker hides: a wireless `key`, an option the owner named in redact_extra, an
// exec argv element 'pkg.section.key=x' or '--password x', and a summary that echoes `uci set`
// (audit 6.7, audit redaction).
func TestTheAuditLogAndRequestCardsHideWhatTheOutputMaskerHides(t *testing.T) {
	s := testServer(t, "\toption redact_extra 'pin'\n"+policyFor("c", []string{"uci_get"}, "network"))
	args := map[string]any{
		"values":  map[string]any{"key": "SECRET-1", "pin": "SECRET-2", "ssid": "Home"},
		"changes": []any{map[string]any{"option": "pin", "value": "SECRET-3"}},
		"argv":    []any{"uci", "set", "wireless.default_radio0.key=SECRET-4", "--password", "SECRET-5"},
	}
	s.audit.Record(AuditEvent{Time: nowISO(), Client: "c", Tool: "exec", Args: args, Outcome: OutcomeOK,
		Summary: "ran uci set wireless.default_radio0.key=SECRET-6"})
	b, _ := os.ReadFile(s.cfg().AuditPath)
	r, ok := s.requests.Open(time.Now(), ttl10, "c", "exec", "uci", args)
	if !ok {
		t.Fatal("no request")
	}
	for where, text := range map[string]string{"audit log": string(b), "request card": r.Args} {
		for _, secret := range []string{"SECRET-1", "SECRET-2", "SECRET-3", "SECRET-4", "SECRET-5", "SECRET-6"} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s holds %s:\n%s", where, secret, text)
			}
		}
		if !strings.Contains(text, "Home") {
			t.Errorf("the %s lost a plain value:\n%s", where, text)
		}
	}
	if args["values"].(map[string]any)["key"] != "SECRET-1" {
		t.Error("redaction changed the live call input")
	}
}
