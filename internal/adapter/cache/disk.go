package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/xMlex/s3vault/internal/port"
)

// ErrInvalidated reports that the entry was removed (invalidated after a PUT,
// evicted, swept) while its populate was still filling it. The caller treats it
// as a plain miss: a retry downloads the version that is current now, instead
// of committing a pre-invalidation body over the fresh removal.
var ErrInvalidated = errors.New("cache entry removed while populating")

// metaTmpSeq makes concurrent sidecar writes use distinct temp names.
var metaTmpSeq atomic.Uint64

// dataTmpSeq gives each populate its own temp name, so a removal that races a
// fill can never truncate or rename over another fill's file (problems.md D6).
var dataTmpSeq atomic.Uint64

const (
	hexIDLen = sha256HexLen
	shardLen = 2
	// atimeFlushInterval limits sidecar rewrites on cache hits (LRU only needs coarse atime).
	atimeFlushInterval = time.Minute
)

const sha256HexLen = 64

// Disk is a plaintext cache under a dedicated directory (os.Root).
//
// An in-memory index tracks live entries for O(1) Usage, in-memory LRU eviction,
// and Get hits without re-reading JSON sidecars. The index is loaded from disk
// at New and updated on Populate / Get / remove / Clear.
type Disk struct {
	root     *os.Root
	dir      string
	ttl      time.Duration
	maxBytes int64
	group    singleflight.Group
	evictMu  sync.Mutex

	idxMu      sync.RWMutex
	index      map[string]indexEntry // key = 64-hex cache id
	totalBytes int64

	// gens counts removals per id (guarded by idxMu). A populate captures the
	// count after taking the entry's flock and discards its result at commit
	// time when it changed: the entry was invalidated while the fill ran, and
	// committing would resurrect the pre-invalidation version.
	gens map[string]uint64
	// epoch is bumped by Clear, which invalidates every id at once. A per-id gen
	// cannot express that, so a fill also captures the epoch and discards itself
	// when it changed.
	epoch uint64
}

var _ port.PlaintextCache = (*Disk)(nil)

type sidecar struct {
	Size         int64     `json:"size"`
	CachedAt     time.Time `json:"cached_at"`
	ATime        time.Time `json:"atime"`
	ExpiresAt    time.Time `json:"expires_at"`
	ETag         string    `json:"etag,omitempty"`
	SHA256       string    `json:"sha256,omitempty"`
	LastModified time.Time `json:"last_modified,omitempty"`
	ValidatedAt  time.Time `json:"validated_at,omitempty"`
}

type indexEntry struct {
	absPath      string
	dataRel      string
	metaRel      string
	size         int64
	atime        time.Time
	expiresAt    time.Time
	cachedAt     time.Time
	etag         string
	sha256       string
	lastModified time.Time
	validatedAt  time.Time
}

// Options configure Disk.
type Options struct {
	Dir      string
	TTL      time.Duration
	MaxBytes int64
}

// New creates the cache directory (0700) and opens it with os.Root.
func New(opt Options) (*Disk, error) {
	if opt.Dir == "" {
		return nil, fmt.Errorf("cache dir is required")
	}
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir cache: %w", err)
	}
	if err := os.Chmod(opt.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod cache: %w", err)
	}
	root, err := os.OpenRoot(opt.Dir)
	if err != nil {
		return nil, fmt.Errorf("open cache root: %w", err)
	}
	d := &Disk{
		root:     root,
		dir:      opt.Dir,
		ttl:      opt.TTL,
		maxBytes: opt.MaxBytes,
		index:    make(map[string]indexEntry),
		gens:     make(map[string]uint64),
	}
	if err := d.loadIndex(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return d, nil
}

// Close releases the directory file descriptor.
func (d *Disk) Close() error {
	if d.root == nil {
		return nil
	}
	return d.root.Close()
}

// Dir returns the cache root path.
func (d *Disk) Dir() string { return d.dir }

func (d *Disk) rel(id port.CacheID) (data, meta, lock, tmp string, err error) {
	s := string(id)
	if !validCacheID(s) {
		return "", "", "", "", fmt.Errorf("invalid cache id")
	}
	base := s[:shardLen] + "/" + s
	return base, base + ".meta", base + ".lock", base + ".tmp", nil
}

func validCacheID(s string) bool {
	return len(s) == hexIDLen && isHex(s)
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// Get returns the plaintext path if a live cache entry exists.
func (d *Disk) Get(ctx context.Context, id port.CacheID) (string, bool, error) {
	p, _, hit, err := d.Lookup(ctx, id)
	return p, hit, err
}

// Lookup returns path and sidecar identity meta for a live cache entry.
func (d *Disk) Lookup(ctx context.Context, id port.CacheID) (string, port.EntryMeta, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", port.EntryMeta{}, false, err
	}
	key := string(id)
	if !validCacheID(key) {
		return "", port.EntryMeta{}, false, fmt.Errorf("invalid cache id")
	}

	now := time.Now().UTC()
	if p, meta, ok := d.lookupIndexed(key, now); ok {
		return p, meta, true, nil
	}

	dataRel, metaRel, _, _, err := d.rel(id)
	if err != nil {
		return "", port.EntryMeta{}, false, err
	}
	sc, err := d.readMeta(metaRel)
	if err != nil {
		if os.IsNotExist(err) {
			return "", port.EntryMeta{}, false, nil
		}
		// Torn/corrupt sidecar (e.g. pre-fix concurrent atime writes): drop and miss.
		_ = d.removeEntry(key, dataRel, metaRel)
		return "", port.EntryMeta{}, false, nil
	}
	if expired(sc, now) {
		_ = d.removeEntry(key, dataRel, metaRel)
		return "", port.EntryMeta{}, false, nil
	}
	if _, err := d.root.Stat(dataRel); err != nil {
		if os.IsNotExist(err) {
			_ = d.root.Remove(metaRel)
			d.forget(key)
			return "", port.EntryMeta{}, false, nil
		}
		return "", port.EntryMeta{}, false, err
	}
	d.remember(key, dataRel, metaRel, sc)
	if sc.ATime.IsZero() || now.Sub(sc.ATime) >= atimeFlushInterval {
		sc.ATime = now
		d.touch(key, sc.ATime)
		_ = d.writeMeta(metaRel, sc)
	}
	return d.abs(dataRel), entryMetaFromSidecar(sc), true, nil
}

// Remove drops a plaintext cache entry if present (best-effort after DeleteObject).
func (d *Disk) Remove(ctx context.Context, id port.CacheID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dataRel, metaRel, _, _, err := d.rel(id)
	if err != nil {
		return err
	}
	return d.removeEntry(string(id), dataRel, metaRel)
}

// MarkValidated refreshes soft-TTL identity fields without rewriting plaintext.
//
// The caller validated the cached body against meta's identity. A concurrent
// Populate may have replaced body and sidecar with a newer version since the
// check: committing would describe fresh bytes with stale identity (problems.md
// D14), so a mismatching sidecar is left untouched and the next revalidation
// refreshes the entry. The entry's flock serializes the read-check-write against
// a populate's rename+sidecar sequence.
func (d *Disk) MarkValidated(ctx context.Context, id port.CacheID, meta port.EntryMeta) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := string(id)
	if !validCacheID(key) {
		return fmt.Errorf("invalid cache id")
	}

	dataRel, metaRel, lockRel, _, err := d.rel(id)
	if err != nil {
		return err
	}

	lf, err := d.acquireLock(lockRel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // shard pruned with the entry: nothing to validate
		}

		return err
	}

	defer func() {
		_ = unlockExclusive(lf)
		_ = lf.Close()
	}()
	sc, err := d.readMeta(metaRel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // the entry is gone; there is nothing to validate
		}
		return err
	}

	if sc.SHA256 != "" && meta.SHA256 != "" && sc.SHA256 != meta.SHA256 {
		return nil
	}

	if sc.SHA256 == "" && sc.ETag != "" && meta.ETag != "" && sc.ETag != meta.ETag {
		return nil
	}
	now := time.Now().UTC()
	if meta.ETag != "" {
		sc.ETag = meta.ETag
	}
	if meta.SHA256 != "" {
		sc.SHA256 = meta.SHA256
	}
	if !meta.LastModified.IsZero() {
		sc.LastModified = meta.LastModified
	}
	if !meta.ValidatedAt.IsZero() {
		sc.ValidatedAt = meta.ValidatedAt.UTC()
	} else {
		sc.ValidatedAt = now
	}
	sc.ATime = now
	if err := d.writeMeta(metaRel, sc); err != nil {
		return err
	}
	d.remember(key, dataRel, metaRel, sc)
	return nil
}

// lookupIndexed serves a hit from the in-memory index (no JSON/stat I/O).
// Returns ("", {}, false) on miss or if the entry was expired and dropped.
func (d *Disk) lookupIndexed(key string, now time.Time) (string, port.EntryMeta, bool) {
	d.idxMu.RLock()
	e, ok := d.index[key]
	d.idxMu.RUnlock()
	if !ok {
		return "", port.EntryMeta{}, false
	}
	if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
		_ = d.removeEntry(key, e.dataRel, e.metaRel)
		return "", port.EntryMeta{}, false
	}
	meta := port.EntryMeta{
		ETag:         e.etag,
		SHA256:       e.sha256,
		LastModified: e.lastModified,
		ValidatedAt:  e.validatedAt,
	}
	if e.atime.IsZero() || now.Sub(e.atime) >= atimeFlushInterval {
		sc := sidecar{
			Size:         e.size,
			CachedAt:     e.cachedAt,
			ATime:        now,
			ExpiresAt:    e.expiresAt,
			ETag:         e.etag,
			SHA256:       e.sha256,
			LastModified: e.lastModified,
			ValidatedAt:  e.validatedAt,
		}
		d.touch(key, now)
		_ = d.writeMeta(e.metaRel, sc)
	}
	return e.absPath, meta, true
}

func entryMetaFromSidecar(sc sidecar) port.EntryMeta {
	return port.EntryMeta{
		ETag:         sc.ETag,
		SHA256:       sc.SHA256,
		LastModified: sc.LastModified,
		ValidatedAt:  sc.ValidatedAt,
	}
}

// entryUnchanged is true when Populate may keep the existing plaintext.
// Empty want identity means "any cached body is fine" (stampede / warm hit).
func entryUnchanged(stored, want port.EntryMeta) bool {
	if want.SHA256 == "" && want.ETag == "" {
		return true
	}
	if want.SHA256 != "" && stored.SHA256 != "" {
		return want.SHA256 == stored.SHA256
	}
	if want.ETag != "" && stored.ETag != "" {
		return want.ETag == stored.ETag
	}
	return false
}

// expired reports whether the sidecar's TTL has passed.
func expired(sc sidecar, now time.Time) bool {
	return !sc.ExpiresAt.IsZero() && !now.Before(sc.ExpiresAt)
}

// isShardName reports whether name is one of the two-hex directories cache entries
// live in. Everything else in the root is not the cache's.
func isShardName(name string) bool {
	return len(name) == shardLen && isHex(name)
}

func (d *Disk) abs(rel string) string {
	return filepath.Join(d.dir, filepath.FromSlash(rel))
}

func (d *Disk) readMeta(rel string) (sidecar, error) {
	b, err := d.root.ReadFile(rel)
	if err != nil {
		return sidecar{}, err
	}
	var sc sidecar
	if err := json.Unmarshal(b, &sc); err != nil {
		return sidecar{}, fmt.Errorf("cache meta: %w", err)
	}
	return sc, nil
}

func (d *Disk) writeMeta(rel string, sc sidecar) error {
	b, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	// Unique tmp + rename: concurrent Get atime updates must not tear the JSON.
	tmpRel := rel + "." + strconv.FormatUint(metaTmpSeq.Add(1), 10) + ".tmp"
	if err := d.root.WriteFile(tmpRel, b, 0o600); err != nil {
		return err
	}
	if err := d.root.Rename(tmpRel, rel); err != nil {
		_ = d.root.Remove(tmpRel)
		return err
	}
	return nil
}

// removeEntry drops the committed entry (data + sidecar). It never destroys
// what an in-flight populate owns: the entry's flock is tried first, and when
// another populate holds it, only the committed files are removed. The running
// fill notices the removal through the generation counter and discards itself
// (ErrInvalidated) instead of renaming a stale body over the fresh removal
// (problems.md D6).
func (d *Disk) removeEntry(key, dataRel, metaRel string) error {
	d.dropGen(key)
	lockRel := dataRel + ".lock"

	lf, locked, lerr := d.tryLockEntry(lockRel)
	if lerr == nil && lf != nil {
		defer func() {
			_ = unlockExclusive(lf)
			_ = lf.Close()
		}()
	}

	if lf == nil {
		locked = false
	}

	var firstErr error

	noteErr := func(err error) {
		if err == nil || os.IsNotExist(err) {
			return
		}

		if firstErr == nil {
			firstErr = err
		}
	}
	if locked {
		// No populate is in flight: the fixed-name tmp of a crashed older
		// populate and the lock file itself are safe to remove. A unique
		// in-flight tmp cannot exist in this state — it lives only while the
		// lock is held. Unlinking the held lock is safe for later openers:
		// acquireLock re-verifies the flocked inode against the path.
		noteErr(d.root.Remove(lockRel))
		noteErr(d.root.Remove(dataRel + ".tmp"))
	}

	noteErr(d.root.Remove(dataRel))
	noteErr(d.root.Remove(metaRel))
	d.forget(key)

	if locked {
		// With the lock still present (busy path) the shard is not empty.
		d.pruneShardIfEmpty(dataRel)
	}

	return firstErr
}

// tryLockEntry opens the entry's lock file and takes its flock without
// blocking. locked=false means a populate is in flight (or the lock does not
// exist yet and there is nothing to exclude).
func (d *Disk) tryLockEntry(lockRel string) (lf *os.File, locked bool, err error) {
	lf, err = d.root.OpenFile(lockRel, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil // no shard directory: nothing to lock
		}

		return nil, false, err
	}

	ok, lerr := tryLockExclusive(lf)
	if lerr != nil || !ok {
		_ = lf.Close()
		return nil, false, lerr
	}

	return lf, true, nil
}

// acquireLock opens and flocks the entry's lock file, verifying that the
// flocked inode is still the one reachable at lockRel. A lock file removed
// while it was held (a populate's deferred cleanup, removeEntry) can race a
// concurrent opener into locking a stale inode beside a fresh one; re-checking
// turns that race into an ordinary retry instead of two writers past one mutex.
func (d *Disk) acquireLock(lockRel string) (*os.File, error) {
	for range 64 {
		lf, err := d.root.OpenFile(lockRel, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("cache lock: %w", err)
		}

		if err := lockExclusive(lf); err != nil {
			_ = lf.Close()
			return nil, err
		}

		same, statErr := sameLockInode(lf, d, lockRel)
		if statErr == nil && same {
			return lf, nil
		}

		_ = unlockExclusive(lf)
		_ = lf.Close()

		if statErr != nil && !os.IsNotExist(statErr) {
			return nil, fmt.Errorf("cache lock: %w", statErr)
		}
		// The lock file was replaced or removed while we waited: retry.
	}

	return nil, fmt.Errorf("cache lock: contention on %s did not settle", lockRel)
}

func sameLockInode(lf *os.File, d *Disk, lockRel string) (bool, error) {
	st1, err := lf.Stat()
	if err != nil {
		return false, err
	}

	st2, err := d.root.Stat(lockRel)
	if err != nil {
		return false, err
	}

	return os.SameFile(st1, st2), nil
}

// dropGen counts one more removal of key. Every removeEntry bumps, so a
// populate that started before the removal discards its result.
func (d *Disk) dropGen(key string) {
	d.idxMu.Lock()
	d.gens[key]++
	d.idxMu.Unlock()
}

func (d *Disk) loadGen(key string) uint64 {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()

	return d.gens[key]
}

func (d *Disk) loadEpoch() uint64 {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()

	return d.epoch
}

// invalidated reports whether the entry (gen) or the whole cache (epoch) was
// removed since a populate captured its generation.
func (d *Disk) invalidated(id port.CacheID, gen, epoch uint64) bool {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()

	return d.gens[string(id)] != gen || d.epoch != epoch
}

// clearGenIf forgets the counter when no removal happened since gen, keeping
// the map bounded by ids that actually raced a removal.
func (d *Disk) clearGenIf(key string, gen uint64) {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()

	if d.gens[key] == gen {
		delete(d.gens, key)
	}
}

func (d *Disk) pruneShardIfEmpty(dataRel string) {
	shard := path.Dir(dataRel)
	if shard == "." || shard == "" {
		return
	}
	sf, err := d.root.Open(shard)
	if err != nil {
		return
	}
	names, err := sf.ReadDir(-1)
	_ = sf.Close()
	if err != nil || len(names) > 0 {
		return
	}
	_ = d.root.Remove(shard)
}

func (d *Disk) remember(key, dataRel, metaRel string, sc sidecar) {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	if old, ok := d.index[key]; ok {
		d.totalBytes -= old.size
	}
	d.index[key] = indexEntry{
		absPath:      d.abs(dataRel),
		dataRel:      dataRel,
		metaRel:      metaRel,
		size:         sc.Size,
		atime:        sc.ATime,
		expiresAt:    sc.ExpiresAt,
		cachedAt:     sc.CachedAt,
		etag:         sc.ETag,
		sha256:       sc.SHA256,
		lastModified: sc.LastModified,
		validatedAt:  sc.ValidatedAt,
	}
	d.totalBytes += sc.Size
}

func (d *Disk) touch(key string, atime time.Time) {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	if e, ok := d.index[key]; ok {
		e.atime = atime
		d.index[key] = e
	}
}

func (d *Disk) forget(key string) {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	if e, ok := d.index[key]; ok {
		d.totalBytes -= e.size
		delete(d.index, key)
	}
}

func (d *Disk) loadIndex() error {
	entries, _, err := d.listEntries()
	if err != nil {
		return fmt.Errorf("load cache index: %w", err)
	}
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	d.index = make(map[string]indexEntry, len(entries))
	d.totalBytes = 0
	for _, e := range entries {
		key := path.Base(e.dataRel)
		d.index[key] = indexEntry{
			absPath:      d.abs(e.dataRel),
			dataRel:      e.dataRel,
			metaRel:      e.metaRel,
			size:         e.size,
			atime:        e.atime,
			expiresAt:    e.expiresAt,
			cachedAt:     e.cachedAt,
			etag:         e.etag,
			sha256:       e.sha256,
			lastModified: e.lastModified,
			validatedAt:  e.validatedAt,
		}
		d.totalBytes += e.size
	}
	return nil
}

// Populate decrypts into the cache once per id+identity (singleflight + lockfile).
func (d *Disk) Populate(ctx context.Context, id port.CacheID, meta port.EntryMeta, fill func(w io.Writer) (port.EntryMeta, error)) (string, error) {
	flight := string(id) + "\x00" + meta.SHA256 + "\x00" + meta.ETag
	v, err, _ := d.group.Do(flight, func() (any, error) {
		return d.populate(ctx, id, meta, fill)
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

func (d *Disk) populate(ctx context.Context, id port.CacheID, meta port.EntryMeta, fill func(w io.Writer) (port.EntryMeta, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Capture before anything else: any removal that lands after this point —
	// invalidation after a PUT, eviction, sweep — must discard this fill
	// (checked again at commit time), so a GET that raced a PUT cannot commit
	// the pre-PUT version over the completed invalidation.
	gen := d.loadGen(string(id))
	epoch := d.loadEpoch()

	if p, stored, hit, err := d.Lookup(ctx, id); err != nil {
		return "", err
	} else if hit && entryUnchanged(stored, meta) {
		return p, nil
	}

	dataRel, metaRel, lockRel, _, err := d.rel(id)
	if err != nil {
		return "", err
	}
	if err := d.root.MkdirAll(string(id)[:shardLen], 0o700); err != nil {
		return "", fmt.Errorf("mkdir shard: %w", err)
	}

	lf, err := d.acquireLock(lockRel)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = unlockExclusive(lf)
		_ = lf.Close()
		_ = d.root.Remove(lockRel)
	}()

	if p, stored, hit, err := d.Lookup(ctx, id); err != nil {
		return "", err
	} else if hit && entryUnchanged(stored, meta) {
		return p, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	return d.fillEntry(id, meta, fill, gen, epoch, dataRel, metaRel)
}

// fillEntry streams one fill into a unique temp, renames it into place and
// commits the sidecar. It runs under the entry's lock; gen is the removal
// counter captured before the fill and epoch the Clear generation, so a change
// in either means the entry was invalidated while the fill ran.
func (d *Disk) fillEntry(id port.CacheID, meta port.EntryMeta, fill func(w io.Writer) (port.EntryMeta, error), gen, epoch uint64, dataRel, metaRel string) (string, error) {
	// Unique per-fill temp: a removal that races this fill can never truncate
	// or rename over another fill's file, and two retries of one part number
	// cannot collide either (problems.md D6).
	tmpRel := dataRel + "." + strconv.FormatUint(dataTmpSeq.Add(1), 10) + ".tmp"
	tf, err := d.root.OpenFile(tmpRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("cache tmp: %w", err)
	}
	tmpOK := false
	defer func() {
		if !tmpOK {
			_ = d.root.Remove(tmpRel)
		}
	}()

	filled, ferr := fill(tf)
	if ferr != nil {
		_ = tf.Close()
		return "", ferr
	}
	// Checked before the rename as well as after it: Clear can remove the shard
	// (and this temp file) while the fill runs, and a removal must discard the
	// fill instead of leaving a half-committed entry.
	if d.invalidated(id, gen, epoch) {
		_ = tf.Close()
		return "", ErrInvalidated
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return "", fmt.Errorf("fsync cache: %w", err)
	}
	st, err := tf.Stat()
	if err != nil {
		_ = tf.Close()
		return "", err
	}
	if err := tf.Close(); err != nil {
		return "", err
	}
	if err := d.root.Chmod(tmpRel, 0o600); err != nil {
		return "", err
	}
	if err := d.root.Rename(tmpRel, dataRel); err != nil {
		return "", fmt.Errorf("rename cache: %w", err)
	}
	tmpOK = true

	sc := commitSidecar(st.Size(), meta, filled, d.ttl)
	if err := d.writeMeta(metaRel, sc); err != nil {
		_ = d.removeEntry(string(id), dataRel, metaRel)
		return "", err
	}

	if d.invalidated(id, gen, epoch) {
		// The entry was removed while this fill was running. Committing would
		// resurrect the pre-removal version past a completed invalidation.
		_ = d.root.Remove(dataRel)
		_ = d.root.Remove(metaRel)
		d.forget(string(id))

		return "", ErrInvalidated
	}

	d.remember(string(id), dataRel, metaRel, sc)
	d.clearGenIf(string(id), gen)
	d.evict()

	return d.abs(dataRel), nil
}

// commitSidecar builds the sidecar for a just-renamed body. The fill may learn
// the identity only while streaming (a cold miss has no container header before
// the body), so its discovered fields win over the declared meta: the sidecar
// written beside the rename always describes exactly these bytes.
func commitSidecar(size int64, meta, filled port.EntryMeta, ttl time.Duration) sidecar {
	now := time.Now().UTC()
	sc := sidecar{
		Size:         size,
		CachedAt:     now,
		ATime:        now,
		ETag:         meta.ETag,
		SHA256:       meta.SHA256,
		LastModified: meta.LastModified,
		ValidatedAt:  meta.ValidatedAt,
	}
	if sc.ValidatedAt.IsZero() {
		sc.ValidatedAt = now
	}

	if filled.SHA256 != "" {
		sc.SHA256 = filled.SHA256
	}

	if filled.ETag != "" {
		sc.ETag = filled.ETag
	}

	if !filled.LastModified.IsZero() {
		sc.LastModified = filled.LastModified
	}

	if ttl > 0 {
		sc.ExpiresAt = now.Add(ttl)
	}

	return sc
}

type entry struct {
	dataRel      string
	metaRel      string
	atime        time.Time
	size         int64
	expiresAt    time.Time
	cachedAt     time.Time
	etag         string
	sha256       string
	lastModified time.Time
	validatedAt  time.Time
}

func (d *Disk) evict() {
	if d.maxBytes <= 0 {
		return
	}
	d.evictMu.Lock()
	defer d.evictMu.Unlock()

	d.idxMu.RLock()
	if d.totalBytes <= d.maxBytes {
		d.idxMu.RUnlock()
		return
	}
	entries := make([]entry, 0, len(d.index))
	for _, e := range d.index {
		entries = append(entries, entry{
			dataRel: e.dataRel,
			metaRel: e.metaRel,
			atime:   e.atime,
			size:    e.size,
		})
	}
	total := d.totalBytes
	d.idxMu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].atime.Before(entries[j].atime)
	})
	for _, e := range entries {
		if total <= d.maxBytes {
			return
		}
		key := path.Base(e.dataRel)
		_ = d.removeEntry(key, e.dataRel, e.metaRel)
		total -= e.size
	}
}

func (d *Disk) listEntries() ([]entry, int64, error) {
	dirf, err := d.root.Open(".")
	if err != nil {
		return nil, 0, err
	}
	defer dirf.Close()
	shards, err := dirf.ReadDir(-1)
	if err != nil {
		return nil, 0, err
	}
	var out []entry
	var total int64
	for _, sh := range shards {
		if !sh.IsDir() || !isShardName(sh.Name()) {
			continue
		}
		sf, err := d.root.Open(sh.Name())
		if err != nil {
			continue
		}
		names, err := sf.ReadDir(-1)
		_ = sf.Close()
		if err != nil {
			continue
		}
		for _, n := range names {
			name := n.Name()
			if n.IsDir() || strings.Contains(name, ".") {
				continue
			}
			if len(name) != hexIDLen || !isHex(name) {
				continue
			}
			dataRel := sh.Name() + "/" + name
			metaRel := dataRel + ".meta"
			sc, err := d.readMeta(metaRel)
			if err != nil {
				continue
			}
			out = append(out, entry{
				dataRel:      dataRel,
				metaRel:      metaRel,
				atime:        sc.ATime,
				size:         sc.Size,
				expiresAt:    sc.ExpiresAt,
				cachedAt:     sc.CachedAt,
				etag:         sc.ETag,
				sha256:       sc.SHA256,
				lastModified: sc.LastModified,
				validatedAt:  sc.ValidatedAt,
			})
			total += sc.Size
		}
	}
	return out, total, nil
}

// Stats is aggregate cache usage.
type Stats struct {
	Entries int   `json:"entries"`
	Bytes   int64 `json:"bytes"`
}

// Usage returns indexed cache occupancy (O(1); no directory walk).
func (d *Disk) Usage() (Stats, error) {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()
	return Stats{Entries: len(d.index), Bytes: d.totalBytes}, nil
}

// SweepExpired removes hard-TTL expired entries from disk and the in-memory index.
// Entries with a zero ExpiresAt (TTL disabled at Populate) are left alone.
func (d *Disk) SweepExpired() int {
	now := time.Now().UTC()
	type doomed struct {
		key, dataRel, metaRel string
	}
	d.idxMu.RLock()
	list := make([]doomed, 0)
	for key, e := range d.index {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			list = append(list, doomed{key: key, dataRel: e.dataRel, metaRel: e.metaRel})
		}
	}
	d.idxMu.RUnlock()

	n := 0
	for _, e := range list {
		if err := d.removeEntry(e.key, e.dataRel, e.metaRel); err != nil {
			continue
		}
		n++
	}
	return n
}

// StartSweeper runs SweepExpired every interval until ctx is cancelled.
// The first sweep runs immediately. interval <= 0 is a no-op.
func (d *Disk) StartSweeper(ctx context.Context, interval time.Duration, log *slog.Logger) {
	if interval <= 0 || d == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	go d.sweepLoop(ctx, interval, log)
}

func (d *Disk) sweepLoop(ctx context.Context, interval time.Duration, log *slog.Logger) {
	run := func() {
		n := d.SweepExpired()
		if n > 0 {
			log.InfoContext(ctx, "cache sweep",
				slog.String("op", "cache"),
				slog.Int("removed", n),
			)
		}
	}
	run()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// Clear deletes cached plaintext and keeps the root directory. It removes cache
// shards only: anything else under the root (a neighbour directory, an operator's
// file) is not the cache's to delete, and the multipart spool used to be exactly
// such a neighbour.
func (d *Disk) Clear() error {
	dirf, err := d.root.Open(".")
	if err != nil {
		return err
	}
	defer dirf.Close()
	names, err := dirf.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, n := range names {
		if !n.IsDir() || !isShardName(n.Name()) {
			continue
		}
		if err := d.root.RemoveAll(n.Name()); err != nil {
			return err
		}
	}
	d.idxMu.Lock()
	d.epoch++
	d.index = make(map[string]indexEntry)
	d.totalBytes = 0
	d.idxMu.Unlock()
	return nil
}
