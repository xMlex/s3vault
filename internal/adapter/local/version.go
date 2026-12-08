package localstore

import (
	"io/fs"

	"github.com/xMlex/s3vault/internal/domain"
)

// FileVersionOf captures the identity a cache entry must match to be considered
// fresh. It is the domain-wide version used by the delete guards as well, so one
// definition decides what "the same file" means everywhere.
func FileVersionOf(fi fs.FileInfo) domain.FileVersion {
	return domain.VersionOf(fi)
}
