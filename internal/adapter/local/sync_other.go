//go:build !unix

package localstore

import "os"

// syncDir is a no-op where the platform cannot fsync a directory (Windows).
// The rename is still atomic for readers; only its crash durability is left to
// the filesystem, as documented in architecture.md.
func syncDir(*os.Root, string) error { return nil }
