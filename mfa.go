package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Optional second factor for the tools that can change or read anything.
//
// The bearer token is something the workstation has. If that workstation is compromised the
// token goes with it, and with a broad grant that is root on the router. A TOTP code is
// something *you* have, on a different device, so a stolen token alone stops being enough.
//
// Deliberately not a code per call. An agent makes bursts of calls, and prompting for six
// digits each time would push people to disable it -- a control that is too annoying to leave
// on protects nothing. Instead one code unlocks a time-boxed window, the way sudo does. The
// window is per client, held in memory only: a daemon restart drops every unlock, which errs
// toward asking again.
//
// Standard RFC 6238: SHA-1, 6 digits, 30-second step. That is what Google Authenticator,
// Aegis, 1Password and the rest implement, so enrolment is a QR scan and nothing bespoke.

const (
	totpStep    = 30 * time.Second
	totpDigits  = 6
	totpSkew    = 1 // accept the adjacent steps: routers drift, phones drift
	mfaFileMode = 0o600
)

// defaultMFAWindow is how long one code keeps the gated tools open.
const defaultMFAWindow = 15 * time.Minute

// MFAStore holds one TOTP secret per client, plus the live unlock state.
//
// The secret is stored raw because TOTP is symmetric -- unlike the bearer tokens, which are
// only ever kept as digests. That is a real difference in blast radius, so the file is 0600
// and lives beside the token store, and `mfa enrol` is the only thing that ever prints it.
type MFAStore struct {
	path string

	mu      sync.Mutex
	stamp   fileStamp            // of path, to notice enrolments by the CLI
	secrets map[string]string    // client -> base32 secret
	unlocks map[string]time.Time // client -> unlocked until
	lastCtr map[string]uint64    // client -> last accepted time-step, for replay

	// Failed-attempt limiter. In memory only, and in the store rather than the Policy: a
	// Policy is rebuilt on every config reload, which would hand an attacker a fresh budget
	// each time `allow` or any other edit touches the file.
	fails    map[string]*failState
	maxFails int
	lockout  time.Duration
}

// failState is one client's run of wrong codes. streak counts lockouts since the last success,
// so a repeat offender waits twice as long each time.
type failState struct {
	count  int
	streak int
	until  time.Time
}

// Limiter defaults and bounds. One hour is the longest a lockout can grow: an attacker holding
// only a client's token can lock the operator out of mfa_unlock for that long, and no longer.
const (
	defaultMFAMaxFailures = 5
	defaultMFALockout     = 300 * time.Second
	maxMFAMaxFailures     = 100
	maxMFALockout         = time.Hour
)

// LockoutError is returned while a client is locked out of mfa_unlock.
type LockoutError struct{ RetryAfter time.Duration }

func (e *LockoutError) Error() string {
	return fmt.Sprintf("too many failed codes: mfa_unlock is locked for this client; retry in %s",
		e.RetryAfter.Round(time.Second))
}

// SetLimit sets how many consecutive wrong codes lock a client out and for how long the first
// lockout lasts. A value that is not positive keeps the default; both are capped.
func (m *MFAStore) SetLimit(maxFails int, lockout time.Duration) {
	if maxFails <= 0 {
		maxFails = defaultMFAMaxFailures
	}
	if maxFails > maxMFAMaxFailures {
		maxFails = maxMFAMaxFailures
	}
	if lockout <= 0 {
		lockout = defaultMFALockout
	}
	if lockout > maxMFALockout {
		lockout = maxMFALockout
	}
	m.mu.Lock()
	m.maxFails, m.lockout = maxFails, lockout
	m.mu.Unlock()
}

// lockoutFor is base doubled once per earlier lockout, capped at an hour.
func lockoutFor(base time.Duration, streak int) time.Duration {
	d := base
	for i := 0; i < streak && d < maxMFALockout; i++ {
		d *= 2
	}
	if d > maxMFALockout {
		d = maxMFALockout
	}
	return d
}

// reloadLocked re-reads the secret file when it has changed on disk. Callers hold m.mu.
//
// `openwrt-mcp mfa enrol` is a separate process writing that file, so without this a running
// daemon keeps the secrets it loaded at startup and rejects every code from a freshly
// enrolled client as "invalid" -- with no hint that a restart is what it wants. `allow`
// already takes effect on a running daemon; enrolment has to behave the same way.
//
// Unlocks and replay counters are runtime state and survive a reload, except for a client
// whose secret actually changed: rotating a secret is what you do when it may be compromised,
// so any window opened under the old one must close.
func (m *MFAStore) reloadLocked() {
	st, err := os.Stat(m.path)
	if err != nil {
		return // no file yet, or unreadable: keep what we have
	}
	if (fileStamp{st}).same(m.stamp) {
		return
	}
	fresh, err := parseMFAFile(m.path)
	if err != nil {
		return // a half-written file must not wipe working secrets
	}
	for client, old := range m.secrets {
		if fresh[client] != old {
			delete(m.unlocks, client)
			delete(m.lastCtr, client)
			delete(m.fails, client) // a rotated secret is the recovery path from a lockout
		}
	}
	m.secrets, m.stamp = fresh, fileStamp{st}
}

func parseMFAFile(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		client, secret, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		out[client] = strings.TrimSpace(secret)
	}
	return out, nil
}

func LoadMFA(path string) (*MFAStore, error) {
	m := &MFAStore{
		path:    path,
		secrets: map[string]string{},
		unlocks: map[string]time.Time{},
		lastCtr: map[string]uint64{},
		fails:   map[string]*failState{},
	}
	m.maxFails, m.lockout = defaultMFAMaxFailures, defaultMFALockout
	fresh, err := parseMFAFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil // no enrolments == no MFA == every policy unaffected. Valid state.
		}
		return nil, err
	}
	m.secrets = fresh
	if st, err := os.Stat(path); err == nil {
		m.stamp = fileStamp{st}
	}
	return m, nil
}

// deviceLabel names the router in the otpauth account, so an authenticator holding secrets
// for several routers can tell them apart.
//
// Without it every enrolment shows up as the same "openwrt-mcp (claude-code)" and you are
// left guessing which entry belongs to which box -- which is exactly what happened with two
// routers: the entries were indistinguishable and the only way to pair them up was trying
// each code against each router.
func deviceLabel() string {
	if h, err := os.Hostname(); err == nil && h != "" && h != "(none)" {
		return h
	}
	if b, err := os.ReadFile("/proc/sys/kernel/hostname"); err == nil {
		if h := strings.TrimSpace(string(b)); h != "" {
			return h
		}
	}
	return ""
}

// Enrol mints a new secret for a client, replacing any existing one. Returns the secret and
// an otpauth:// URI for a QR code. Re-enrolling invalidates the old secret, which is the
// recovery path when a phone is lost.
//
// device names the router in the account label; empty falls back to the hostname.
func (m *MFAStore) Enrol(client, issuer, device string) (secret, uri string, err error) {
	buf := make([]byte, 20) // 160 bits, per RFC 4226 section 4
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)

	m.mu.Lock()
	m.secrets[client] = secret
	delete(m.unlocks, client) // a new secret must not inherit an old unlock
	delete(m.lastCtr, client)
	delete(m.fails, client) // and re-enrolling is how a locked-out operator recovers
	snapshot := make(map[string]string, len(m.secrets))
	for k, v := range m.secrets {
		snapshot[k] = v
	}
	m.mu.Unlock()

	if err := m.save(snapshot); err != nil {
		return "", "", err
	}

	// otpauth label is "Issuer:AccountName". The router goes in the account, so apps show
	// e.g. "openwrt-mcp (claude-code@OpenWrt)" and two routers never collide.
	account := client
	if device == "" {
		device = deviceLabel()
	}
	if device != "" {
		account = client + "@" + device
	}
	label := url.PathEscape(issuer + ":" + account)
	uri = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		label, secret, url.QueryEscape(issuer), totpDigits, int(totpStep.Seconds()))
	return secret, uri, nil
}

func (m *MFAStore) save(secrets map[string]string) error {
	var b strings.Builder
	b.WriteString("# openwrt-mcp TOTP secrets. Treat as credentials: anyone who reads this\n" +
		"# file can generate valid codes. Re-run `openwrt-mcp mfa enrol <client>` to rotate.\n")
	clients := make([]string, 0, len(secrets))
	for c := range secrets {
		clients = append(clients, c)
	}
	sortStrings(clients)
	for _, c := range clients {
		fmt.Fprintf(&b, "%s %s\n", c, secrets[c])
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	// Write-and-rename so a crash mid-write cannot leave a half-file that locks you out.
	tmp := mfaTmpPath(m.path)
	if err := writeSynced(tmp, []byte(b.String()), mfaFileMode); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func (m *MFAStore) Enrolled(client string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	return m.secrets[client] != ""
}

func (m *MFAStore) Clients() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.secrets))
	for c := range m.secrets {
		out = append(out, c)
	}
	sortStrings(out)
	return out
}

// Unlock validates a code and opens the window. The error text is deliberately the same for
// "no secret" and "wrong code" -- distinguishing them tells an attacker which clients are
// worth attacking, so a client with no secret is counted and locked out exactly like one with.
//
// maxFails consecutive wrong codes lock the client out for the lockout time, doubling on each
// repeat to one hour. During a lockout every code is refused without being checked, so a
// correct one is not consumed. The wrong code that trips the limit already returns the
// lockout, which is what makes the start of a lockout visible in the audit log.
func (m *MFAStore) Unlock(client, code string, window time.Duration, now time.Time) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	if err := m.attemptLocked(client, code, now); err != nil {
		return time.Time{}, err
	}
	until := now.Add(window)
	m.unlocks[client] = until
	return until, nil
}

// Verify checks a code the way Unlock does, with the same failed-attempt limit and the same
// single-use rule, but opens no window: it proves the second factor for one action (approving a call
// in chat) and leaves the unlock state alone.
func (m *MFAStore) Verify(client, code string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	return m.attemptLocked(client, code, now)
}

// attemptLocked is one counted attempt: refused without a look during a lockout, otherwise checked,
// with a success clearing the count and a failure adding to it. Callers hold m.mu.
func (m *MFAStore) attemptLocked(client, code string, now time.Time) error {
	if f := m.fails[client]; f != nil && now.Before(f.until) {
		return &LockoutError{RetryAfter: f.until.Sub(now)}
	}
	err := m.checkLocked(client, code, now)
	if err == nil {
		delete(m.fails, client) // success clears the count and the streak
		return nil
	}
	if m.fails == nil {
		m.fails = map[string]*failState{}
	}
	f := m.fails[client]
	if f == nil {
		f = &failState{}
		m.fails[client] = f
	}
	f.count++
	limit, base := m.maxFails, m.lockout
	if limit <= 0 {
		limit = defaultMFAMaxFailures
	}
	if base <= 0 {
		base = defaultMFALockout
	}
	if f.count >= limit {
		d := lockoutFor(base, f.streak)
		f.streak++
		f.count = 0
		f.until = now.Add(d)
		return &LockoutError{RetryAfter: d}
	}
	return err
}

// checkLocked is the code check proper. Callers hold m.mu and have handled the lockout.
func (m *MFAStore) checkLocked(client, code string, now time.Time) error {
	secret := m.secrets[client]
	code = strings.TrimSpace(code)
	if secret == "" || len(code) != totpDigits {
		return fmt.Errorf("invalid code")
	}

	step := uint64(now.Unix()) / uint64(totpStep.Seconds())
	for skew := -totpSkew; skew <= totpSkew; skew++ {
		ctr := step + uint64(skew)
		want, err := totpAt(secret, ctr)
		if err != nil {
			return fmt.Errorf("invalid code")
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) != 1 {
			continue
		}
		// Replay: a code is single-use. Without this, a code shoulder-surfed or captured
		// from a log is good for its whole 90-second acceptance span.
		if last, seen := m.lastCtr[client]; seen && ctr <= last {
			return fmt.Errorf("code already used")
		}
		m.lastCtr[client] = ctr
		return nil
	}
	return fmt.Errorf("invalid code")
}

// UnlockedUntil returns when the client's window closes, and whether it is open now.
func (m *MFAStore) UnlockedUntil(client string, now time.Time) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.unlocks[client]
	if !ok || !now.Before(until) {
		return time.Time{}, false
	}
	return until, true
}

// Lock closes the window immediately -- the "I am done, re-lock it" path.
func (m *MFAStore) Lock(client string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.unlocks, client)
}

func totpAt(secret string, counter uint64) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).
		DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	// Dynamic truncation, RFC 4226 section 5.4.
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off]&0x7f) << 24) | (uint32(sum[off+1]) << 16) |
		(uint32(sum[off+2]) << 8) | uint32(sum[off+3])

	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, v%mod), nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// parseMFAWindow accepts the same duration spellings as grant expiry.
func parseMFAWindow(s string) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return defaultMFAWindow, nil
	}
	d, err := parseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("mfa_window must be positive")
	}
	return d, nil
}
