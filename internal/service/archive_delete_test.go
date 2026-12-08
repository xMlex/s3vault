package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/xMlex/s3vault/internal/adapter/encrypt"
	"github.com/xMlex/s3vault/internal/adapter/scanner"
	"github.com/xMlex/s3vault/internal/container"
	"github.com/xMlex/s3vault/internal/domain"
	"github.com/xMlex/s3vault/internal/keying"
	"github.com/xMlex/s3vault/internal/service"
)

// hookStore runs a one-shot callback before the first range read. ResolveRemote
// performs that read after the local file was hashed, which is exactly the
// window in which the source can change between the hash and the delete.
type hookStore struct {
	*memStore

	onRange func()
}

func (h *hookStore) GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, domain.ObjectMeta, error) {
	if h.onRange != nil {
		fn := h.onRange
		h.onRange = nil

		fn()
	}

	return h.memStore.GetRange(ctx, key, start, end)
}

// The delete flags used to remove whatever sat at AbsPath when the decision was
// made, even if the file had been rewritten between the hash and the removal.
// The new bytes were then the only copy gone. The snapshot captured by the
// scanner must be re-checked before the unlink.
func TestArchiveDeleteRefusesSourceChangedAfterHash(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("Windows has no inode change time: a same-size rewrite with a restored mtime is indistinguishable")
	}

	root := t.TempDir()
	p := filepath.Join(root, "a.log")
	old := time.Now().Add(-48 * time.Hour)
	original := []byte("payload")

	require.NoError(t, os.WriteFile(p, original, 0o600))
	require.NoError(t, os.Chtimes(p, old, old))

	inner := newMemStore()
	putContained(t, inner, "pre/a.log", original)

	mutated := false

	store := &hookStore{memStore: inner}
	store.onRange = func() {
		// Same size, same mtime: only the inode change time and the digest
		// differ, so a size+mtime check alone would still delete the file.
		assert.NoError(t, os.WriteFile(p, []byte("PAYLOAD"), 0o600))
		assert.NoError(t, os.Chtimes(p, old, old))

		mutated = true
	}

	svc := service.NewArchive(
		scanner.New(scanner.Options{}),
		keying.Mapper{Prefix: testKeyPrefix},
		store,
		encrypt.Passthrough{},
		nil,
	)

	st, err := svc.Run(context.Background(), service.ArchiveOptions{
		Root:           root,
		OlderThan:      time.Hour,
		Workers:        1,
		DeleteIfExists: true,
	})

	require.True(t, mutated, "the test must exercise the hash/delete window")

	require.Error(t, err, "a source that changed after hashing must not be deleted silently")
	assert.Equal(t, 1, st.Failed)

	_, statErr := os.Stat(p)
	require.NoError(t, statErr, "the rewritten source is the only copy left; it must survive")
}

// With follow_symlinks the scanner reports the target as AbsPath and the link as
// RelPath. The delete flags then unlinked the target, leaving a dangling link.
func TestArchiveDeleteFollowSymlinkRemovesLinkNotTarget(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	target := filepath.Join(root, "target.log")
	link := filepath.Join(root, "link.log")
	old := time.Now().Add(-48 * time.Hour)

	require.NoError(t, os.WriteFile(target, []byte("payload"), 0o600))
	require.NoError(t, os.Chtimes(target, old, old))
	require.NoError(t, os.Symlink(target, link))

	scan := scanner.New(scanner.Options{FollowSymlinks: true})

	info, err := scan.Stat(root, link)
	require.NoError(t, err)

	store := newMemStore()
	svc := service.NewArchive(scan, keying.Mapper{Prefix: testKeyPrefix}, store, encrypt.Passthrough{}, nil)

	st, _, err := svc.UploadFile(context.Background(), info, service.ArchiveOptions{
		Root:              root,
		DeleteAfterUpload: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, st.Uploaded)

	_, statErr := os.Stat(target)
	require.NoError(t, statErr, "deleting the symlink must never remove its target")

	_, lstatErr := os.Lstat(link)
	require.ErrorIs(t, lstatErr, os.ErrNotExist, "the link itself is what the delete flag owns")
}

// A writer that loses the source-changed race drops the object it just wrote.
// That compensation must not delete an object another writer has replaced with
// good bytes in the meantime.
func TestArchiveUploadDoesNotDeleteForeignOverwrite(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	p := filepath.Join(root, "a.log")
	require.NoError(t, os.WriteFile(p, []byte("payload"), 0o600))

	info, err := scanner.New(scanner.Options{}).Stat(root, p)
	require.NoError(t, err)

	foreign := []byte("foreign-writer-won")
	sum := sha256.Sum256(foreign)
	hdr, err := container.Marshal(container.Header{
		Version:       container.VersionV1,
		PlaintextSize: int64(len(foreign)),
		SHA256:        sum[:],
		Enc:           container.EncNone,
	})
	require.NoError(t, err)

	foreignObject := append(append([]byte(nil), hdr...), foreign...)
	store := &foreignOverwriteStore{
		memStore: newMemStore(),
		object:   foreignObject,
	}
	svc := service.NewArchive(scanner.New(scanner.Options{}), keying.Mapper{Prefix: testKeyPrefix}, store, encrypt.Passthrough{}, nil)

	_, _, err = svc.UploadFile(context.Background(), info, service.ArchiveOptions{
		Root:            root,
		PlaintextSHA256: sumHex([]byte("some other content")),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "source changed during upload")

	stored, ok := store.body["pre/a.log"]
	require.True(t, ok, "the object replaced by another writer must survive the compensation")
	assert.Equal(t, foreignObject, stored)
}

// foreignOverwriteStore replaces every Put with an object written by a
// different process, as if two writers raced for one key.
type foreignOverwriteStore struct {
	*memStore

	object []byte
}

func (f *foreignOverwriteStore) Put(ctx context.Context, key string, r io.Reader, meta domain.PutMeta) error {
	if err := f.memStore.Put(ctx, key, r, meta); err != nil {
		return err
	}

	return f.memStore.Put(ctx, key, bytes.NewReader(f.object), domain.PutMeta{})
}

// The target check alone is not enough: the link itself can be replaced by a
// regular file between the scan and the unlink. The delete flag owns the
// symlink, so the replacement must be reported, not removed.
func TestArchiveDeleteRefusesReplacedSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	target := filepath.Join(root, "target.log")
	link := filepath.Join(root, "link.log")

	require.NoError(t, os.WriteFile(target, []byte("payload"), 0o600))
	require.NoError(t, os.Symlink(target, link))

	scan := scanner.New(scanner.Options{FollowSymlinks: true})
	info, err := scan.Stat(root, link)
	require.NoError(t, err)

	require.NoError(t, os.Remove(link))
	require.NoError(t, os.WriteFile(link, []byte("precious-new-file"), 0o600))

	svc := service.NewArchive(scan, keying.Mapper{Prefix: testKeyPrefix}, newMemStore(), encrypt.Passthrough{}, nil)
	_, _, err = svc.UploadFile(context.Background(), info, service.ArchiveOptions{Root: root, DeleteAfterUpload: true})
	require.Error(t, err)

	b, readErr := os.ReadFile(link) //nolint:gosec // test temp path
	require.NoError(t, readErr, "the file that replaced the link must survive")
	assert.Equal(t, "precious-new-file", string(b))
}
