package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A refused call becomes a request an operator can approve (docs/luci-approvals.md, 8.2). The
// store holds the requests, the mirror file lets the rpcd plugin (8.3) list them, and a held call
// waits here for the answer. A request carries only what the daemon derived from the call: no
// text the agent wrote, so the owner reads facts, not an argument.
//
// A client has one open request for grants, a card that lists everything it lacks (cards.go): a
// further refused call, or request_access, adds to it. One task is then one answer, not one per call.

const (
	maxOpenPerClient  = 5
	maxOpenTotal      = 50
	requestRatePerMin = 10 // new requests per client per minute, against reflex-click fatigue
	requestArgsMax    = 512
	// requestKeepClosed is how long a decided or expired request stays listed, so a held call and
	// the operator's page both see the outcome.
	requestKeepClosed = 10 * time.Minute

	defaultRequestTTL  = time.Hour
	minRequestTTL      = time.Minute
	maxRequestTTL      = 24 * time.Hour
	defaultRequestWait = 300 * time.Second
	maxRequestWait     = 600 * time.Second
)

// requestsPath is RAM on the router: a reboot clears every request, which is the right outcome.
var requestsPath = "/var/run/openwrt-mcp/requests.json"

// requestPoll is how often a held call re-reads the policy and its request. A variable so tests
// need not wait whole seconds.
var requestPoll = time.Second

type RequestState string

const (
	reqOpen    RequestState = "open"
	reqAllowed RequestState = "allowed"
	reqDenied  RequestState = "denied"
	reqExpired RequestState = "expired"
	// reqConsumed is a per-call approval (kindCall) that its call has used: it never matches again.
	reqConsumed RequestState = "consumed"
)

// kindCall marks a request for one call under a grant that already covers it (callapproval.go). An
// empty Kind is the usual request for a grant. A call request is bound to the call's arguments and
// its approval is a one-shot token, not a grant.
const kindCall = "call"

// callTokenTTL is how long an approved call may still be made, counted from the decision.
const callTokenTTL = 5 * time.Minute

// renotifyAfter: something added to a card this long after the owner was told of it is news again.
const renotifyAfter = 10 * time.Minute

type Request struct {
	ID       string       `json:"id"`
	Kind     string       `json:"kind,omitempty"`
	Client   string       `json:"client"`
	Tool     string       `json:"tool"`
	Scope    string       `json:"scope"`
	Args     string       `json:"args"`
	ArgsHash string       `json:"args_hash"`
	Created  time.Time    `json:"created"`
	Expires  time.Time    `json:"expires"`
	LastSeen time.Time    `json:"last_seen"`
	State    RequestState `json:"state"`
	Decided  time.Time    `json:"decided,omitzero"`
	Decider  string       `json:"decider,omitempty"`

	// Items is what a request for grants asks for; Tool, Scope and Args above sum it up. Rev counts
	// the changes to the list: an answer names the one it saw, so nothing added since is approved.
	Items []RequestItem `json:"items,omitempty"`
	Rev   int           `json:"rev,omitempty"`

	// bind identifies the exact call a kindCall request is for. It is the hash of the raw arguments,
	// so it is kept in memory only: the stored ArgsHash covers the redacted text, which two calls
	// that differ in a masked value share.
	bind string

	notified time.Time // when onNew last ran for it
}

// key is what makes two requests the same one: the client for grants, and the tool, the scope and
// the arguments too for a call.
func (r *Request) key() string {
	if r.Kind != kindCall {
		return r.Client
	}
	return r.Client + "\x00" + r.Tool + "\x00" + r.Scope + "\x00" + r.bind
}

type RequestStore struct {
	mu    sync.Mutex
	path  string
	sink  func(AuditEvent)
	extra func() []string // the owner's redact_extra names for the card text; nil: none
	onNew func(Request)   // tells the owner of a new request, with the lock held: it must not block
	byID  map[string]*Request
	made  map[string][]time.Time // creation times per client, for the rate limit
	byKey map[string]string      // Request.key -> id of the open request

	// The mirror as this process last wrote or read it, so adoptLocked re-reads only a file
	// another process (the rpcd plugin) has changed since.
	seenMod  time.Time
	seenSize int64
}

func NewRequestStore(path string, sink func(AuditEvent)) *RequestStore {
	return &RequestStore{path: path, sink: sink, byID: map[string]*Request{},
		made: map[string][]time.Time{}, byKey: map[string]string{}}
}

// Open is OpenItems for one tool on some scopes.
func (rs *RequestStore) Open(now time.Time, ttl time.Duration, client, tool, scope string, args any) (Request, bool) {
	text, hash := requestArgs(args, rs.extraNames())
	return rs.OpenItems(now, ttl, client, []RequestItem{{Tool: tool, Scope: scope, Args: text, hash: hash}})
}

// OpenItems records what a client lacks: on its open card when it has one, otherwise as a new card.
// ok is false at a cap or the rate limit: the call is then refused as it always was.
func (rs *RequestStore) OpenItems(now time.Time, ttl time.Duration, client string, items []RequestItem) (Request, bool) {
	if len(items) == 0 {
		return Request{}, false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	if id, ok := rs.byKey[client]; ok {
		r := rs.byID[id]
		merged, added := mergeItems(r.Items, items)
		if len(merged) > maxCardItems {
			return Request{}, false
		}
		r.LastSeen = now // the expiry stays put: repeating a call must not keep a request open
		if added {
			r.setItems(merged)
			r.Rev++
			r.Expires = now.Add(ttl) // the owner has something new to read
			rs.emit("request", r, fmt.Sprintf("added to %s: %s on %s", r.ID, items[0].Tool, orStar(items[0].Scope)))
		}
		rs.saveLocked()
		if r.State == reqOpen {
			if added && now.Sub(r.notified) > renotifyAfter {
				rs.notifyLocked(now, r)
			}
			return *r, true
		}
		// Answered while this was being added: that answer was for the shorter list. Ask anew.
	}
	merged, _ := mergeItems(nil, items)
	if len(merged) > maxCardItems {
		return Request{}, false
	}
	r := &Request{Client: client}
	r.setItems(merged)
	r.ArgsHash = items[0].hash
	return rs.addLocked(now, ttl, r)
}

func (rs *RequestStore) extraNames() []string {
	if rs.extra == nil {
		return nil
	}
	return rs.extra()
}

// OpenCall records a call that a grant covers but a human must approve (kindCall). bind identifies
// the exact arguments: two calls with different arguments are two requests.
func (rs *RequestStore) OpenCall(now time.Time, ttl time.Duration, client, tool, scope string, args any, bind string) (Request, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	probe := Request{Kind: kindCall, Client: client, Tool: tool, Scope: scope, bind: bind}
	if id, ok := rs.byKey[probe.key()]; ok {
		r := rs.byID[id]
		r.LastSeen = now // the expiry stays put: repeating a call must not keep a request open
		rs.saveLocked()
		return *r, true
	}
	text, hash, fits := callCardArgs(args, rs.extraNames())
	if !fits {
		return Request{}, false // never a cut call card; awaitCallApproval refuses first with its own reason
	}
	probe.Args, probe.ArgsHash = text, hash
	return rs.addLocked(now, ttl, &probe)
}

// addLocked opens r unless a cap or the rate limit is in the way.
func (rs *RequestStore) addLocked(now time.Time, ttl time.Duration, r *Request) (Request, bool) {
	client := r.Client
	perClient, total := 0, 0
	for _, r := range rs.byID {
		if r.State == reqOpen {
			total++
			if r.Client == client {
				perClient++
			}
		}
	}
	if perClient >= maxOpenPerClient || total >= maxOpenTotal {
		return Request{}, false
	}
	cut := now.Add(-time.Minute)
	recent := rs.made[client][:0]
	for _, t := range rs.made[client] {
		if t.After(cut) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= requestRatePerMin {
		rs.made[client] = recent
		return Request{}, false
	}
	rs.made[client] = append(recent, now)

	r.ID, r.State = newRequestID(rs.byID), reqOpen
	r.Created, r.Expires, r.LastSeen = now, now.Add(ttl), now
	rs.byID[r.ID] = r
	rs.byKey[r.key()] = r.ID
	rs.emit("request", r, fmt.Sprintf("open %s: %s on %s", r.ID, r.Tool, r.Scope))
	rs.saveLocked()
	rs.notifyLocked(now, r)
	return *r, true
}

func (rs *RequestStore) notifyLocked(now time.Time, r *Request) {
	r.notified = now
	if rs.onNew != nil {
		rs.onNew(*r)
	}
}

// Decide settles an open request once. Concurrent or repeated decisions on the same id lose with
// "already ...": a decision is consumed exactly once.
func (rs *RequestStore) Decide(id string, allow bool, actor string, now time.Time) (Request, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	r, ok := rs.byID[id]
	if !ok {
		return Request{}, fmt.Errorf("no request %q", id)
	}
	if r.State != reqOpen {
		return *r, fmt.Errorf("request %s is already %s", id, r.State)
	}
	state := reqDenied
	if allow {
		state = reqAllowed
	}
	rs.closeLocked(r, state, actor, now)
	rs.emit("decide", r, fmt.Sprintf("%s %s by %s", r.ID, state, actor))
	rs.saveLocked()
	return *r, nil
}

// Resolve takes what a grant now covers off an open card (the CLI `allow`, a chat answer, or a
// decision whose grant was written first), and marks the card allowed when nothing is left. The
// rest keeps waiting. It is a no-op once the request is settled.
func (rs *RequestStore) Resolve(id, actor string, now time.Time, covered func(RequestItem) bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	r, ok := rs.byID[id]
	if !ok || r.State != reqOpen {
		return
	}
	var left []RequestItem
	for _, it := range r.Items {
		if !covered(it) {
			left = append(left, it)
		}
	}
	switch {
	case len(left) == 0:
		rs.closeLocked(r, reqAllowed, actor, now)
		rs.emit("decide", r, fmt.Sprintf("%s allowed by %s", r.ID, actor))
	case len(left) < len(r.Items):
		r.setItems(left)
		r.Rev++
		rs.emit("decide", r, fmt.Sprintf("%s allowed in part by %s; the rest is still open", r.ID, actor))
	default:
		return
	}
	rs.saveLocked()
}

func (rs *RequestStore) Get(id string, now time.Time) (Request, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	if r, ok := rs.byID[id]; ok {
		return *r, true
	}
	return Request{}, false
}

// List returns every kept request, oldest first.
func (rs *RequestStore) List(now time.Time) []Request {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	return rs.listLocked()
}

func (rs *RequestStore) listLocked() []Request {
	out := make([]Request, 0, len(rs.byID))
	for _, r := range rs.byID {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.Before(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// sweepLocked expires open requests past their time and forgets old closed ones. Every method
// calls it first, so there is no timer and no state that is wrong between calls.
func (rs *RequestStore) sweepLocked(now time.Time) {
	rs.adoptLocked(false)
	changed := false
	for id, r := range rs.byID {
		switch {
		case r.State == reqAllowed && r.Kind == kindCall && now.After(r.Expires):
			// An approval nobody used in time: it can no longer be consumed.
			rs.closeLocked(r, reqExpired, "", now)
			rs.emit("expire", r, fmt.Sprintf("%s approved but not used in time", r.ID))
			changed = true
		case r.State == reqOpen && now.After(r.Expires):
			rs.closeLocked(r, reqExpired, "", now)
			rs.emit("expire", r, fmt.Sprintf("%s expired unanswered", r.ID))
			changed = true
		case r.State != reqOpen && now.Sub(r.Decided) > requestKeepClosed:
			delete(rs.byID, id)
			changed = true
		}
	}
	if changed {
		rs.saveLocked()
	}
}

func (rs *RequestStore) closeLocked(r *Request, state RequestState, actor string, now time.Time) {
	r.State, r.Decider, r.Decided = state, actor, now
	if r.Kind == kindCall && state == reqAllowed {
		r.Expires = now.Add(callTokenTTL) // the clock for the retry starts at the answer
	}
	delete(rs.byKey, r.key())
}

// Consume uses up the approval of exactly this call: an allowed, unexpired kindCall request of the
// same client, tool, scope and arguments. It reports whether it found one; of any number of
// concurrent identical calls, one gets true.
func (rs *RequestStore) Consume(client, tool, scope, bind string, now time.Time) bool {
	_, ok := rs.ConsumeID(client, tool, scope, bind, now)
	return ok
}

// ConsumeID is Consume, and names the request it used.
func (rs *RequestStore) ConsumeID(client, tool, scope, bind string, now time.Time) (string, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.sweepLocked(now)
	for _, r := range rs.byID {
		if r.Kind == kindCall && r.State == reqAllowed && r.Client == client && r.Tool == tool && r.Scope == scope &&
			r.bind == bind && !now.After(r.Expires) {
			r.State = reqConsumed
			rs.emit("consume", r, fmt.Sprintf("%s used by the call it approved", r.ID))
			rs.saveLocked()
			return r.ID, true
		}
	}
	return "", false
}

func (rs *RequestStore) emit(kind string, r *Request, summary string) {
	if rs.sink != nil {
		rs.sink(AuditEvent{Time: nowISO(), Client: r.Client, Tool: kind, Scope: r.Scope, Outcome: OutcomeOK, Summary: summary})
	}
}

// saveLocked mirrors the requests for the rpcd plugin: write-and-rename, 0600, under the mirror
// lock and after taking in any decision the plugin wrote, so a save never erases one. A failure is
// logged and otherwise ignored, because a mirror that cannot be written must not stop a call.
func (rs *RequestStore) saveLocked() {
	if rs.path == "" {
		return
	}
	unlock, err := lockMirror(rs.path)
	if err == nil {
		defer unlock()
		rs.adoptLocked(true)
		err = writeMirror(rs.path, rs.listLocked())
	}
	if err != nil {
		log.Printf("openwrt-mcp: cannot write %s: %v", rs.path, err)
		return
	}
	rs.noteMirrorLocked()
}

func (rs *RequestStore) noteMirrorLocked() {
	if fi, err := os.Stat(rs.path); err == nil {
		rs.seenMod, rs.seenSize = fi.ModTime(), fi.Size()
	}
}

// adoptLocked takes in the answers the rpcd plugin wrote to the mirror: a request still open
// here that the file shows settled is closed the same way. force skips the change check, for a
// caller that holds the lock and is about to overwrite the file.
func (rs *RequestStore) adoptLocked(force bool) {
	if rs.path == "" {
		return
	}
	fi, err := os.Stat(rs.path)
	if err != nil || (!force && fi.ModTime().Equal(rs.seenMod) && fi.Size() == rs.seenSize) {
		return
	}
	disk, err := readMirror(rs.path)
	if err != nil {
		return
	}
	for _, d := range disk {
		if r, ok := rs.byID[d.ID]; ok && r.State == reqOpen && d.State != reqOpen {
			if len(d.Items) > 0 {
				r.setItems(d.Items) // what was answered, not what was added since
			}
			rs.closeLocked(r, d.State, d.Decider, d.Decided)
		}
	}
	rs.seenMod, rs.seenSize = fi.ModTime(), fi.Size()
}

// readMirror returns the requests in the mirror file; a missing file holds none.
func readMirror(path string) ([]Request, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Requests []Request `json:"requests"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc.Requests, nil
}

func writeMirror(path string, reqs []Request) error {
	if reqs == nil {
		reqs = []Request{}
	}
	b, err := json.MarshalIndent(struct {
		Requests []Request `json:"requests"`
	}{reqs}, "", "\t")
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err == nil {
		tmp := path + ".tmp"
		if err = writeSynced(tmp, b, privateMode); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	return err
}

// The mirror has two writers in two processes, the daemon and the rpcd plugin, so each change to
// it is a read-modify-write under a lock file. O_EXCL makes taking it atomic; a lock older than
// mirrorLockStale belongs to a process that died and is broken.
const (
	mirrorLockStale = 10 * time.Second
	mirrorLockWait  = 3 * time.Second
)

func lockMirror(path string) (unlock func(), err error) {
	lock := path + ".lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(mirrorLockWait)
	for {
		f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateMode)
		if err == nil {
			f.Close()
			return func() { os.Remove(lock) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if fi, serr := os.Stat(lock); serr == nil && time.Since(fi.ModTime()) > mirrorLockStale {
			os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("the request mirror is locked by another process")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// requestArgs renders the arguments the way the audit log holds them (redacted), capped, and
// hashes that same text, so the hash never lets a guessed secret be checked. A grant request shows
// them for context only; a call card uses callCardArgs, which never drops or cuts a byte.
func requestArgs(args any, extra []string) (string, string) {
	b, hash := redactedArgsJSON(args, extra)
	return truncate(sanitizeText(b), requestArgsMax), hash
}

func redactedArgsJSON(args any, extra []string) (string, string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // "<redacted>" stays readable
	b := []byte(nil)
	if args != nil && enc.Encode(redactWith(args, extra)) == nil { // map keys come out sorted
		b = bytes.TrimSpace(buf.Bytes())
	}
	sum := sha256.Sum256(b)
	return string(b), hex.EncodeToString(sum[:])
}

// callCardArgs is the text of a call card: the redacted arguments with every invisible character
// escaped, never dropped, and never cut. The approval is bound to the full call, so the human must
// see all of it; fits is false when it is longer than the card holds, and the call is then refused.
func callCardArgs(args any, extra []string) (text, hash string, fits bool) {
	b, hash := redactedArgsJSON(args, extra)
	text = escapeInvisible(b)
	return text, hash, len(text) <= requestArgsMax
}

// escapeInvisible writes control, format (Cf) and line/paragraph separator characters, and invalid
// UTF-8, as visible \uXXXX (\UXXXXXXXX above U+FFFF). The input is JSON text, where a literal
// backslash is already \\, so an escape made here never looks like an argument's own text.
func escapeInvisible(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029:
			if r > 0xFFFF {
				fmt.Fprintf(&b, "\\U%08x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func newRequestID(taken map[string]*Request) string {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err) // the system has no randomness: nothing safe to do
		}
		if id := hex.EncodeToString(b[:]); taken[id] == nil {
			return id
		}
	}
}

// ---------------------------------------------------------------- held calls

type approval struct {
	p       *Policy
	waited  time.Duration
	reqID   string
	release func()              // the in-flight slot taken while holding; nil when none was
	input   *mcp.CallToolResult // set when the client is asked to approve in chat: returned as is
	denial  string              // set when the call must be refused
	code    string
	note    string // appended to the result of a call that ran under approval
	mfaDone bool   // the call's second factor was proven in the approval itself
}

// awaitApproval handles a call the policy refused: it puts what the call lacks on the client's
// card, and with request_wait set holds the call until a grant covers it, the request is denied, or
// the wait ends. A hold takes an in-flight slot, so held calls cannot be used to pile up work.
func (s *Server) awaitApproval(ctx context.Context, sess *mcp.ServerSession, answers mcp.InputResponseMap, client, tool string, scopes []string, reason, missing string, in, args any) approval {
	deny := func(text string) approval { return approval{denial: text, code: codePolicyDenied} }
	if missing == "" { // a rate limit: more access is not what the call lacks
		return deny(reason)
	}
	cfg := s.cfg()
	item, refusal := newRequestItem(tool, missing, in, args, cfg.RedactExtra)
	if refusal != "" {
		return deny(refusal + "\n" + reason)
	}
	bind := callBind(tool, in)
	req, ok := s.requests.OpenItems(time.Now(), cfg.RequestTTL, client, []RequestItem{item})
	if !ok {
		return deny(reason)
	}
	if blocks := chatBlocks(cfg, sess, client, item); blocks != nil {
		ans, answered := answers[chatInputKey].(*mcp.ElicitResult)
		if !answered {
			return approval{input: chatPrompt(req, item)}
		}
		s.applyChatAnswer(req, item, blocks, ans)
		now := time.Now()
		if got, ok := s.requests.Get(req.ID, now); ok && got.State == reqDenied {
			return deny("denied by the operator: request " + req.ID + " was refused")
		}
		if p, _, _ := s.cfg().authoriseCall(client, tool, scopes, bind, now); p != nil {
			return approval{p: p, reqID: req.ID}
		}
		if ans.Action == "decline" {
			return deny(chatDeclined(reason, req, now))
		}
	}
	denial := requestHint(reason, req, time.Now())
	if cfg.RequestWait <= 0 {
		return deny(denial)
	}

	var release func()
	if !slotExempt[tool] {
		var refusal string
		var ok bool
		if release, refusal, ok = s.holdSlot(ctx, client); !ok {
			return deny(denial) // this client already holds its share of slots waiting
		} else if release == nil {
			return approval{denial: refusal, code: codeTimeout}
		}
	}
	giveUp := func(a approval) approval {
		if release != nil {
			release()
		}
		return a
	}
	started := time.Now()
	timer := time.NewTimer(cfg.RequestWait)
	defer timer.Stop()
	tick := time.NewTicker(requestPoll)
	defer tick.Stop()
	for {
		now := time.Now()
		got, known := s.requests.Get(req.ID, now) // before the policy: the grant is written first
		if known && got.State == reqDenied {
			return giveUp(deny("denied by the operator: request " + req.ID + " was refused"))
		}
		cfg := s.cfg()
		if p, _, _ := cfg.authoriseCall(client, tool, scopes, bind, now); p != nil {
			s.requests.Resolve(req.ID, "policy", now, func(it RequestItem) bool { return cfg.coversItem(client, it, now) })
			return approval{p: p, waited: now.Sub(started), reqID: req.ID, release: release}
		}
		if known && got.State == reqAllowed {
			return giveUp(deny(fmt.Sprintf("denied by the operator: request %s was answered without %s on %s", req.ID, tool, item.label())))
		}
		select {
		case <-ctx.Done():
			return giveUp(deny("cancelled while waiting for approval of request " + req.ID))
		case <-timer.C:
			// The request stays open: a retry after approval works.
			return giveUp(deny(denial))
		case <-tick.C:
		}
	}
}

// requestHint adds where to approve the request, after the first line of the usual refusal,
// which keeps its CLI fallback.
func requestHint(reason string, r Request, now time.Time) string {
	mins := max(1, int((r.Expires.Sub(now)+time.Minute-1)/time.Minute))
	hint := fmt.Sprintf("  approve: LuCI → Services → MCP Server (request %s, open %d min), then call again", r.ID, mins)
	if r.Kind != kindCall {
		hint += "\n  more calls to come? list them all with request_access now: they join this request and one answer covers them"
	}
	first, rest, found := strings.Cut(reason, "\n")
	if !found {
		return reason + "\n" + hint
	}
	return first + "\n" + hint + "\n" + rest
}
