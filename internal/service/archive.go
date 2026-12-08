package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	stdhash "hash"
	"io"
	"log/slog"
	"mime"
	"os"
	"path"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/xMlex/s3vault/internal/container"
	"github.com/xMlex/s3vault/internal/domain"
	"github.com/xMlex/s3vault/internal/hash"
	"github.com/xMlex/s3vault/internal/identity"
	"github.com/xMlex/s3vault/internal/iocopy"
	"github.com/xMlex/s3vault/internal/keying"
	"github.com/xMlex/s3vault/internal/metrics"
	"github.com/xMlex/s3vault/internal/port"
)

// ArchiveOptions control a single archive run.
type ArchiveOptions struct {
	Root              string
	OlderThan         time.Duration
	DryRun            bool
	Workers           int
	FailFast          bool
	DeleteAfterUpload bool
	DeleteIfExists    bool   // delete local file when remote already has identical content (skip)
	ExplicitKey       string // optional path relative to s3.prefix; skips Mapper.Key
	Op                string // metrics op label; default metrics.OpArchive
	// PlaintextSHA256, when set, skips hashing the local file (the S3 facade hashed the request body while spooling).
	PlaintextSHA256 string
}

// Archive scans local files and uploads them through ObjectStore.
type Archive struct {
	scan    port.Scanner
	keys    keying.Mapper
	store   port.ObjectStore
	enc     port.Encryptor
	logger  *slog.Logger
	metrics *metrics.Collector
	framing bool // see writesRaw: a hop always frames, even at encryption.mode=none
}

// NewArchive constructs the archive pipeline.
func NewArchive(scan port.Scanner, keys keying.Mapper, store port.ObjectStore, enc port.Encryptor, logger *slog.Logger) *Archive {
	if logger == nil {
		logger = slog.Default()
	}
	if enc == nil {
		enc = nopEncryptor{}
	}
	return &Archive{scan: scan, keys: keys, store: store, enc: enc, logger: logger}
}

// WithFraming marks this Archive as a hop rather than a leaf writer, so it writes
// the S3VCTR01 container even when encryption.mode=none. The gateway sets it: it
// is a client of the storage in front of it, and the container is the only thing
// that lets the next reader know a layer was removed. This is wiring fixed by the
// command, not configuration — there is no key for it.
func (a *Archive) WithFraming(framing bool) *Archive {
	a.framing = framing
	return a
}

// WithMetrics attaches a Prometheus collector. A nil collector is a no-op.
func (a *Archive) WithMetrics(m *metrics.Collector) *Archive {
	a.metrics = m
	return a
}

// WithProfile returns a view that writes through another key namespace and
// encryptor. The value has no mutable shared state of its own, so a shallow copy
// is safe; store, logger, metrics and the framing flag stay shared.
func (a *Archive) WithProfile(keys keying.Mapper, enc port.Encryptor) *Archive {
	c := *a
	c.keys = keys

	if enc == nil {
		enc = nopEncryptor{}
	}

	c.enc = enc

	return &c
}

// WithStore returns a view that writes to another object store. It is used for
// a user whose destination is not the gateway's global s3.* backend.
func (a *Archive) WithStore(store port.ObjectStore) *Archive {
	c := *a
	c.store = store

	return &c
}

type nopEncryptor struct{}

func (nopEncryptor) Encrypt(_ context.Context, dst io.Writer, src io.Reader) error {
	_, err := iocopy.Copy(dst, src)
	return err
}

func (nopEncryptor) Decrypt(ctx context.Context, dst io.Writer, src io.Reader) error {
	return nopEncryptor{}.Encrypt(ctx, dst, src)
}

// Run walks root and processes matching files. Dry-run never calls the store.
func (a *Archive) Run(ctx context.Context, opts ArchiveOptions) (domain.ArchiveStats, error) {
	started := time.Now()
	if opts.Workers < 1 {
		opts.Workers = 1
	}
	if err := a.requireBackend(opts.DryRun); err != nil {
		return domain.ArchiveStats{}, err
	}

	var (
		found    atomic.Int64
		uploaded atomic.Int64
		skipped  atomic.Int64
		failed   atomic.Int64
		bytes    atomic.Int64
	)

	op := opts.Op
	if op == "" {
		op = metrics.OpArchive
	}

	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(opts.Workers)

	for info, err := range a.scan.Scan(ctx, opts.Root, opts.OlderThan) {
		if err != nil {
			failed.Add(1)
			a.metrics.File(op, metrics.ResultFailed)
			a.logger.Error("scan", slog.String("op", "archive"), slog.Any("err", err))
			if opts.FailFast {
				_ = g.Wait()
				return finish(&found, &uploaded, &skipped, &failed, &bytes, started), err
			}
			continue
		}
		found.Add(1)
		a.metrics.File(op, metrics.ResultFound)
		info := info
		g.Go(func() error {
			n, action, err := a.handle(ctx, opts, info)
			a.noteResult(op, action, err, n, opts.DryRun, &uploaded, &skipped, &failed, &bytes)
			if err != nil {
				a.logger.Error("process file",
					slog.String("op", "archive"),
					slog.String("path", info.RelPath),
					slog.Any("err", err),
				)
				if opts.FailFast {
					return err
				}
			}
			return nil
		})
	}

	waitErr := g.Wait()
	st := finish(&found, &uploaded, &skipped, &failed, &bytes, started)
	if waitErr != nil {
		return st, waitErr
	}
	if failed.Load() > 0 {
		return st, domain.ErrPartialFailures
	}
	return st, nil
}

// UploadFile archives one file (no mtime filter). Stats match an archive run of a single path.
// The returned action is the identity decision for that file (upload / skip / omit / fail).
func (a *Archive) UploadFile(ctx context.Context, info domain.FileInfo, opts ArchiveOptions) (domain.ArchiveStats, identity.Action, error) {
	started := time.Now()
	if opts.Op == "" {
		opts.Op = metrics.OpUpload
	}
	if err := a.requireBackend(opts.DryRun); err != nil {
		return domain.ArchiveStats{}, identity.ActionUnknown, err
	}

	var found, uploaded, skipped, failed, bytes atomic.Int64
	found.Add(1)
	a.metrics.File(opts.Op, metrics.ResultFound)

	n, action, err := a.handle(ctx, opts, info)
	a.noteResult(opts.Op, action, err, n, opts.DryRun, &uploaded, &skipped, &failed, &bytes)
	st := finish(&found, &uploaded, &skipped, &failed, &bytes, started)
	if err != nil {
		return st, action, err
	}
	return st, action, nil
}

func (a *Archive) noteResult(op string, action identity.Action, err error, n int64, dryRun bool, uploaded, skipped, failed, bytes *atomic.Int64) {
	switch {
	case err != nil:
		failed.Add(1)
		a.metrics.File(op, metrics.ResultFailed)
	case action == identity.ActionSkip:
		skipped.Add(1)
		a.metrics.File(op, metrics.ResultSkipped)
	case action == identity.ActionUpload && !dryRun:
		uploaded.Add(1)
		bytes.Add(n)
		a.metrics.File(op, metrics.ResultUploaded)
		a.metrics.AddBytes(metrics.DirUpload, n)
	}
}

func (a *Archive) requireBackend(dryRun bool) error {
	if dryRun {
		return nil
	}

	if a.store == nil {
		return domain.ErrStoreRequired
	}

	return nil
}

func (a *Archive) objectKey(opts ArchiveOptions, info domain.FileInfo) (string, error) {
	if opts.ExplicitKey != "" {
		return a.keys.FromRequestPath(opts.ExplicitKey)
	}
	return a.keys.Key(opts.Root, info.AbsPath)
}

func (a *Archive) handle(ctx context.Context, opts ArchiveOptions, info domain.FileInfo) (int64, identity.Action, error) {
	if err := ctx.Err(); err != nil {
		return 0, identity.ActionUnknown, err
	}
	key, err := a.objectKey(opts, info)
	if err != nil {
		return 0, identity.ActionUnknown, fmt.Errorf("object key: %w", err)
	}
	op := opts.Op
	if op == "" {
		op = metrics.OpArchive
	}
	a.logger.Info("file",
		slog.String("op", op),
		slog.String("path", info.RelPath),
		slog.String("key", key),
		slog.Int64("size", info.Size),
		slog.Bool("dry_run", opts.DryRun),
	)
	if opts.DryRun {
		return 0, identity.ActionUpload, nil
	}

	sum, remote, err := a.resolveRemote(ctx, opts, info, key)
	if err != nil {
		return 0, identity.ActionUnknown, err
	}
	action := identity.Decide(sum, info.Size, remote)
	switch action {
	case identity.ActionSkip:
		a.logger.Info("skip existing", slog.String("op", op), slog.String("key", key), slog.String("action", actionName(action)))
		if err := a.maybeDeleteLocal(opts, info, action); err != nil {
			return 0, action, err
		}
		return 0, action, nil
	}

	if err := a.upload(ctx, key, info, sum); err != nil {
		return 0, identity.ActionUpload, err
	}
	if err := a.maybeDeleteLocal(opts, info, identity.ActionUpload); err != nil {
		return info.Size, identity.ActionUpload, err
	}
	return info.Size, identity.ActionUpload, nil
}

// maybeDeleteLocal removes the source file when the matching delete flag is set.
// ActionSkip (identical remote) → DeleteIfExists; ActionUpload → DeleteAfterUpload.
//
// The snapshot the decision was made from is re-checked first. The hash and the
// remote identity are read before the network round trip, so without this guard
// a file rewritten in that window would be deleted although the only copy of the
// new bytes is local (and the remote still holds the old version). With
// follow_symlinks the unlink targets the link, never the file it points at.
func (a *Archive) maybeDeleteLocal(opts ArchiveOptions, info domain.FileInfo, action identity.Action) error {
	switch {
	case action == identity.ActionUpload && opts.DeleteAfterUpload:
	case action == identity.ActionSkip && opts.DeleteIfExists:
	default:
		return nil
	}

	if err := ensureUnchanged(info); err != nil {
		return err
	}

	path := info.AbsPath
	if info.SymlinkPath != "" {
		// The target was checked above; the link itself can still have been
		// replaced (by a regular file, say) in the same window. Only unlink it
		// while it is still the symlink the scan reported.
		st, err := os.Lstat(info.SymlinkPath)
		if err != nil {
			return fmt.Errorf("delete local symlink: %w", err)
		}

		if st.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("%s is no longer a symlink; not deleting it", info.SymlinkPath)
		}

		path = info.SymlinkPath
	}

	if err := os.Remove(path); err != nil {
		return fmt.Errorf("delete local file: %w", err)
	}

	return nil
}

// ensureUnchanged re-stats the source and compares the full file version with
// the snapshot the upload decision was built from. Size and mtime alone would
// miss a same-size rewrite that preserved the timestamp; the change time and
// inode identity catch it. A zero version means the snapshot came from a
// synthetic file (the facade's spool), which no delete flag ever addresses.
func ensureUnchanged(info domain.FileInfo) error {
	if info.Version.ModTime.IsZero() {
		return nil
	}

	st, err := os.Stat(info.AbsPath)
	if err != nil {
		return fmt.Errorf("delete local file: %w", err)
	}

	if got := domain.VersionOf(st); !got.Equal(info.Version) {
		return fmt.Errorf("source changed after it was archived; not deleting %s", info.AbsPath)
	}
	return nil
}

func actionName(a identity.Action) string {
	switch a {
	case identity.ActionUpload:
		return "upload"
	case identity.ActionSkip:
		return "skip"
	default:
		return "unknown"
	}
}

// writesRaw reports whether objects are written without the S3VCTR01 container.
//
// encryption.mode decides the payload, and with it the container: mode=none stores
// the bare payload, because a container would carry no enc marker, no wrap and no
// provider, and would exist only to hold the plaintext digest — which travels in
// PutMeta instead (see domain.PutMeta). Every encrypting mode wraps, so a reader
// can always tell ciphertext from plaintext by the header alone.
//
// framing overrides that for a process that is a hop rather than a leaf writer —
// the gateway, which is a client of the storage in front of it. A hop must frame
// even when it does not encrypt: the container is how the next reader knows a layer
// was removed and what it contained, and the format has no marker of whose layer it
// is. Without it, a mode=none gateway would strip the client's own layer as if it
// were its own.
func (a *Archive) writesRaw() bool { return !a.framing && encryptName(a.enc) == "none" }

// resolveRemote returns the local plaintext SHA-256 and the remote identity.
// The local file is always hashed: the digest drives Decide and travels with the
// object as identity, so it is needed for containerless writes too. A
// caller-supplied digest is validated here because both object shapes consume it
// — a malformed one would silently disable content-skip instead of failing.
func (a *Archive) resolveRemote(ctx context.Context, opts ArchiveOptions, info domain.FileInfo, key string) (string, domain.ObjectMeta, error) {
	sum := opts.PlaintextSHA256
	if sum == "" {
		var err error
		sum, err = hash.FileSHA256(info.AbsPath)
		if err != nil {
			return "", domain.ObjectMeta{}, fmt.Errorf("checksum: %w", err)
		}
	} else if !isHexSHA256(sum) {
		return "", domain.ObjectMeta{}, fmt.Errorf("plaintext sha256 %q: not a 64-character hex digest", sum)
	}
	meta, err := identity.ResolveRemote(ctx, a.store, key)
	if err != nil {
		return "", domain.ObjectMeta{}, err
	}
	return sum, meta, nil
}

// isHexSHA256 reports whether s is a 64-character lowercase hex digest.
func isHexSHA256(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func (a *Archive) upload(ctx context.Context, key string, info domain.FileInfo, sum string) error {
	started := time.Now()

	var hdrBytes []byte

	putMeta := domain.PutMeta{
		// The content type belongs to the object name the client sees, not to the
		// spool file the bytes happen to live in: a PutObject body is spooled as
		// "s3vault-s3put-123", whose extension is empty.
		ContentType:   mime.TypeByExtension(path.Ext(key)),
		PlaintextSize: info.Size,
	}
	if a.writesRaw() {
		// No container: identity moves to PutMeta so the store can expose the
		// digest on HEAD and content-skip keeps working.
		putMeta.PlaintextSHA256 = sum
	} else {
		var err error
		hdrBytes, err = buildContainerHeader(sum, info.Size, info.ModTime,
			encryptName(a.enc), encryptWrap(a.enc), encryptProvider(a.enc), cryptoProThumbprint(a.enc))
		if err != nil {
			return err
		}
	}

	digest := &digestReader{h: sha256.New()}
	pr, wait := a.encryptPipe(ctx, info.AbsPath, digest)

	body := pr
	if len(hdrBytes) > 0 {
		body = io.MultiReader(bytes.NewReader(hdrBytes), pr)
	}

	putErr := a.store.Put(ctx, key, body, putMeta)
	waitErr := wait()

	if putErr != nil {
		return putErr
	}

	if waitErr != nil {
		return waitErr
	}

	// The header/PutMeta identity came from an earlier snapshot: the scanner's
	// stat plus a separate hash read. Prove the streamed bytes are still that
	// snapshot. A file that changed mid-read would otherwise be committed under
	// a header that lies about it, and a later Decide could call it identical
	// and let --delete-if-exists remove the only good copy (problems.md D8).
	if got := digest.hex(); digest.n != info.Size || got != sum {
		// The object that was just written describes bytes it does not contain:
		// drop it rather than leave a lying entry for the next Decide/GET. The
		// drop is conditional: another writer may have replaced the key with a
		// good object while this upload was failing, and an unconditional
		// Delete would destroy that writer's data.
		a.dropLyingObject(ctx, key, sum)

		return fmt.Errorf("source changed during upload: declared %d bytes sha256 %s, streamed %d bytes sha256 %s",
			info.Size, sum, digest.n, got)
	}

	a.metrics.ObserveUpload(time.Since(started), info.Size)

	return nil
}

// dropLyingObject removes the object this upload just committed when its header
// declares the digest of the snapshot it was supposed to contain. It does not
// delete when the object's identity differs: that object belongs to another
// writer that won the race, and removing it would be data loss rather than
// cleanup. An unknown identity is left in place for the same reason.
func (a *Archive) dropLyingObject(ctx context.Context, key, declared string) {
	remote, err := identity.ResolveRemote(ctx, a.store, key)
	if err != nil {
		a.logger.Warn("failed upload left an object that could not be identified",
			slog.String("op", "archive"), slog.String("key", key), slog.Any("err", err))

		return
	}

	if !remote.Exists || remote.SHA256 == "" || remote.SHA256 != declared {
		a.logger.Warn("failed upload left an object written by another process; not deleting it",
			slog.String("op", "archive"), slog.String("key", key),
			slog.String("declared", declared), slog.String("found", remote.SHA256))

		return
	}

	if err := a.store.Delete(ctx, key); err != nil {
		a.logger.Warn("failed upload could not drop its object",
			slog.String("op", "archive"), slog.String("key", key), slog.Any("err", err))
	}
}

// digestReader hashes and counts the plaintext as the encryptor pulls it, so
// upload can prove the streamed bytes are the ones the header declares.
type digestReader struct {
	r io.Reader
	h stdhash.Hash
	n int64
}

func (d *digestReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if n > 0 {
		d.n += int64(n)
		_, _ = d.h.Write(p[:n])
	}

	return n, err
}

func (d *digestReader) hex() string { return hex.EncodeToString(d.h.Sum(nil)) }

// encryptPipe opens path and streams a.enc.Encrypt over it through an io.Pipe.
// The returned reader yields the ciphertext; wait joins the producer goroutine
// and must be called exactly once after the reader is consumed (or abandoned).
// A non-nil digest observes the plaintext the encryptor reads.
func (a *Archive) encryptPipe(ctx context.Context, path string, digest *digestReader) (io.Reader, func() error) {
	pr, pw := io.Pipe()
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		f, err := os.Open(path) //nolint:gosec // path comes from the local scanner, not user input
		if err != nil {
			_ = pw.CloseWithError(err)
			return err
		}
		defer f.Close()
		// The pipe is unbuffered, so every Write of the encryptor would be one
		// handoff to the uploader. A buffered writer turns a chunk (64 KiB by
		// default) into a quarter of a pipe round trip.
		bw := bufio.NewWriterSize(pw, iocopy.BufferSize)

		var src io.Reader = f
		if digest != nil {
			digest.r = f
			src = digest
		}

		if err = a.enc.Encrypt(ctx, bw, src); err != nil {
			_ = pw.CloseWithError(err)
			return err
		}

		if err = bw.Flush(); err != nil {
			_ = pw.CloseWithError(err)
			return err
		}

		_ = pw.Close()

		return nil
	})

	return pr, func() error {
		_ = pr.Close()
		return g.Wait()
	}
}

func buildContainerHeader(shaHex string, size int64, mtime time.Time, encName, wrapName, provider, thumbHex string) ([]byte, error) {
	sum, err := container.SHA256FromHex(shaHex)
	if err != nil {
		return nil, err
	}
	tp, err := container.ThumbprintFromHex(thumbHex)
	if err != nil {
		return nil, err
	}
	return container.Marshal(container.Header{
		Version:       container.VersionV1,
		PlaintextSize: size,
		SHA256:        sum,
		Enc:           container.EncFromName(encName),
		Wrap:          container.WrapFromName(wrapName),
		Provider:      provider,
		Thumbprint:    tp,
		SourceMTime:   mtime,
	})
}

func encryptName(enc port.Encryptor) string {
	type named interface {
		Name() string
	}
	if n, ok := enc.(named); ok {
		return n.Name()
	}
	return "unknown"
}

func encryptWrap(enc port.Encryptor) string {
	type withWrap interface {
		Wrap() string
	}
	if w, ok := enc.(withWrap); ok {
		return w.Wrap()
	}
	return ""
}

func encryptProvider(enc port.Encryptor) string {
	type withProvider interface {
		Provider() string
	}
	if p, ok := enc.(withProvider); ok {
		return p.Provider()
	}
	return ""
}

func cryptoProThumbprint(enc port.Encryptor) string {
	type withTP interface {
		CryptoProThumbprint() string
	}
	if t, ok := enc.(withTP); ok {
		return t.CryptoProThumbprint()
	}
	return ""
}

func finish(found, uploaded, skipped, failed, bytes *atomic.Int64, started time.Time) domain.ArchiveStats {
	return domain.ArchiveStats{
		Found:         int(found.Load()),
		Uploaded:      int(uploaded.Load()),
		Skipped:       int(skipped.Load()),
		Failed:        int(failed.Load()),
		BytesUploaded: bytes.Load(),
		Duration:      time.Since(started),
	}
}
