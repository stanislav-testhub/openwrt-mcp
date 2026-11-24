package main

import "os"

// fileStamp is the version of a file a reader last loaded: the policy file, the token file and the
// MFA secrets, which other processes (the CLI, LuCI) rewrite while the daemon runs. The modification
// time alone misses a rewrite inside one timestamp tick (10 ms on the ext4 of an OpenWrt 25.12 VM,
// 1 s on jffs2), and a revoke landing there went unseen until the next edit (audit 6.7). Every
// writer of these files either changes the size (`allow` appends) or renames a new file over the
// old one (a new inode), so size and identity catch what the time misses. The zero stamp is a
// missing file.
type fileStamp struct{ fi os.FileInfo }

// same reports whether b is the version a was taken from.
func (a fileStamp) same(b fileStamp) bool {
	if a.fi == nil || b.fi == nil {
		return a.fi == nil && b.fi == nil
	}
	return a.fi.ModTime().Equal(b.fi.ModTime()) && a.fi.Size() == b.fi.Size() && os.SameFile(a.fi, b.fi)
}
