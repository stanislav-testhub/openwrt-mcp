package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Redaction is owned by the recorder, never by callers, so a new tool cannot
// accidentally leak a plaintext secret into the log by forgetting to scrub it.
//
// Note the deliberate omission of a bare "key": keyId / publicKey / pubkey are safe
// identifiers and redacting them would make the log useless for debugging. The
// router-specific additions over Haven's list are psk, wgkey and private_key.
var secretKeySubstrings = []string{
	"password", "passwd", "secret", "token", "credential",
	"apikey", "api_key", "privatekey", "private_key", "passphrase",
	"psk", "wgkey", "encryption_key", "preshared", "pwd",
	"shared_key", "faskey", // DAWN's AP-to-AP key, openNDS's FAS key
}

const redacted = "<redacted>"

// reSecretOption matches UCI option names that hold a secret without saying so in a way
// isSecretKey can see: wireless `key` (and WEP's key1..key4). A bare "key" is not in
// secretKeySubstrings because keyId or publicKey are identifiers; here the context is known.
// The rest are add-on options that hold a credential under any config (see also configSecrets).
var reSecretOption = lazyRegexp(`(?i)^(key[0-9]*|setup_?key|auth_?key|quic_key|auth_pass|auth_str|proxy_string|outbound_json|[a-z0-9_]*proxy_links|urltest_fallback_links)$`)

// isSecretOption is the one rule for "does this option or key hold a secret". The audit log and
// the output masker both call it, so they cannot drift apart.
func isSecretOption(name string) bool {
	return isSecretKey(name) || reSecretOption.MatchString(name)
}

// redact masks a call's arguments for the audit log and a request card (and so the push payload
// and chat prompt made from it) with the output masker's rule, extra names included: what the log
// holds never shows a secret a tool result would hide (audit 6.7). It works on a copy, since v is
// the live call input, and an argument that cannot be copied is not logged at all.
func redact(v any) any { return redactWith(v, nil) }

func redactWith(v any, extra []string) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return redacted
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var c any
	if dec.Decode(&c) != nil {
		return redacted
	}
	m := &jsonMasker{extra: extra}
	return m.walk(c)
}

// valueIsSecret says whether the "value"/"values" fields of t hold a secret: the request named a
// secret option, or t itself names one in "option" ({"option":"key","value":"<wifi password>"}).
// The audit log and the output masker both ask it, with their own idea of a secret name.
func valueIsSecret(t map[string]any, inherited bool, secretName func(string) bool) bool {
	if o, ok := t["option"].(string); ok && secretName(o) {
		return true
	}
	return inherited
}

func isSecretKey(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range secretKeySubstrings {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

type Outcome string

const (
	OutcomeOK     Outcome = "OK"
	OutcomeDenied Outcome = "DENIED" // first-class: "we said no" is not the same as "it broke"
	OutcomeError  Outcome = "ERROR"
)

type AuditEvent struct {
	Time     string  `json:"time"`
	Client   string  `json:"client"`
	Tool     string  `json:"tool,omitempty"`
	Scope    string  `json:"scope,omitempty"`
	Args     any     `json:"args,omitempty"`
	Outcome  Outcome `json:"outcome"`
	Summary  string  `json:"summary,omitempty"`
	Via      string  `json:"via,omitempty"` // "permit-all" when a permit-all grant authorised the call
	Error    string  `json:"error,omitempty"`
	Duration int64   `json:"duration_ms"`
}

type Auditor struct {
	mu    sync.Mutex
	path  string
	maxMB int
	extra func() []string // the owner's redact_extra names, as the config has them now; nil: none
}

func (a *Auditor) extraNames() []string {
	if a.extra == nil {
		return nil
	}
	return a.extra()
}

func NewAuditor(p string, maxMB int) *Auditor { return &Auditor{path: p, maxMB: maxMB} }

// auditorFor is the auditor of a loaded config, its redact_extra names included: the CLI and the
// rpcd plugin record with it.
func auditorFor(cfg *Config) *Auditor {
	a := NewAuditor(cfg.AuditPath, cfg.AuditMaxMB)
	a.extra = func() []string { return cfg.RedactExtra }
	return a
}

// Record never returns an error and never blocks the request path on failure:
// auditing must not be able to break the thing it is auditing.
func (a *Auditor) Record(e AuditEvent) {
	extra := a.extraNames()
	if e.Args != nil {
		e.Args = redactWith(e.Args, extra)
		// A TOTP code is a credential for the next 90 seconds and the only secret mfa_unlock
		// takes. It is masked here, for that tool, because "code" is too common a name to hide
		// in every tool's arguments.
		if m, ok := e.Args.(map[string]any); ok && e.Tool == "mfa_unlock" {
			if _, has := m["code"]; has {
				m["code"] = redacted
			}
		}
	}
	// Summaries and errors can carry router output; the log holds no control characters, so a
	// terminal that tails it is safe too.
	e.Summary = truncate(sanitizeText(maskUCIText(e.Summary, extra)), 240)
	e.Error = truncate(sanitizeText(maskUCIText(e.Error, extra)), 240)
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(path.Dir(a.path), 0o700); err != nil {
		return
	}
	a.rotateLocked()
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (a *Auditor) rotateLocked() {
	st, err := os.Stat(a.path)
	if err != nil || st.Size() < int64(a.maxMB)*1024*1024 {
		return
	}
	_ = os.Rename(a.path, auditRotatedPath(a.path)) // one generation is enough; eMMC is 64GB but logs are not the point
}

// truncate cuts s to at most n bytes, backing up to a character boundary, and ends in "…" when it cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func nowISO() string { return time.Now().UTC().Format(time.RFC3339) }
