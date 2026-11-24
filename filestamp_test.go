package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A rewrite inside the timestamp tick of the version a reader loaded keeps the modification time:
// ticks are 10 ms on the ext4 of an OpenWrt 25.12 VM and 1 s on jffs2, and on the VM a scripted
// allow, call and revoke left the revoked client allowed in 3 of 150 runs (audit 6.7). These tests
// pin the old time on the new version, so only the size or the file's identity tells them apart.

// sameTick replaces path with body and gives it the modification time the old version had. With
// rename it writes a new file and renames it over the old one, as every writer here does;
// otherwise it rewrites the file in place.
func sameTick(t *testing.T, path, body string, rename bool) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	target := path
	if rename {
		target = path + ".new"
	}
	if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if rename {
		if err := os.Rename(target, path); err != nil {
			t.Fatal(err)
		}
	}
	if now, _ := os.Stat(path); !now.ModTime().Equal(st.ModTime()) {
		t.Fatal("precondition: the new version should carry the old modification time")
	}
}

func TestAPolicyEditInTheSameTimestampTickIsSeen(t *testing.T) {
	for _, c := range []struct {
		name   string
		rename bool
		edit   func(string) string
	}{
		// Same size, new file: only its identity differs.
		{"renamed, same size", true, func(b string) string { return strings.Replace(b, "'c'", "'d'", 1) }},
		// Same file, rewritten shorter: only the size differs.
		{"in place, shorter", false, func(b string) string { return b[:strings.Index(b, "config policy")] }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := testServer(t, policyFor("c", []string{"logread"}, "*"))
			allowed := func() bool {
				ok, _ := s.cfg().Authorise("c", "logread", nil, time.Now())
				return ok
			}
			if !allowed() {
				t.Fatal("precondition: the grant should apply")
			}
			b, err := os.ReadFile(s.configPath)
			if err != nil {
				t.Fatal(err)
			}
			sameTick(t, s.configPath, c.edit(string(b)), c.rename)
			if allowed() {
				t.Error("a revoke in the same timestamp tick was not seen: the client is still allowed")
			}
		})
	}
}

func TestAnUnpairInTheSameTimestampTickIsSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens")
	daemon, err := LoadTokens(path)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := daemon.Mint("claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := daemon.Resolve(tok); !ok {
		t.Fatal("precondition: the fresh token should resolve")
	}
	// `openwrt-mcp unpair` writes the file again; the daemon must not need a later tick to see it.
	st, _ := os.Stat(path)
	cli, err := LoadTokens(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := cli.Revoke("claude-code"); n != 1 {
		t.Fatalf("revoked %d tokens, want 1", n)
	}
	if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if _, ok := daemon.Resolve(tok); ok {
		t.Error("an unpair in the same timestamp tick was not seen: the token still resolves")
	}
}

func TestASecretRotationInTheSameTimestampTickIsSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mfa")
	cli, _ := LoadMFA(path)
	s1, _, err := cli.Enrol("a", "openwrt-mcp", "testrouter")
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := LoadMFA(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	c1, _ := totpAt(s1, uint64(now.Unix())/30)
	if _, err := daemon.Unlock("a", c1, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if _, _, err := cli.Enrol("a", "openwrt-mcp", "testrouter"); err != nil { // rotate: same size, new file
		t.Fatal(err)
	}
	if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	daemon.Unlock("a", "000000", time.Minute, now) // any call triggers the reload
	if _, open := daemon.UnlockedUntil("a", now); open {
		t.Error("a rotation in the same timestamp tick was not seen: the window opened under the old secret is still open")
	}
}
