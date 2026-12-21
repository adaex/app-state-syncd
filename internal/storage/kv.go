package storage

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adaex/app-state-syncd/internal/config"
	"github.com/adaex/app-state-syncd/internal/fsutil"
)

var (
	ErrNotFound           = errors.New("not found")
	ErrNotModified        = errors.New("not modified")
	ErrPreconditionFailed = errors.New("precondition failed")
	ErrInvalidKey         = errors.New("invalid identifier")
)

type KVMeta struct {
	Namespace   string `json:"namespace"`
	Key         string `json:"key"`
	Revision    uint64 `json:"revision"`
	ETag        string `json:"etag"`
	SHA256      string `json:"sha256"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	UpdatedAt   int64  `json:"updated_at"`
	Deleted     bool   `json:"deleted,omitempty"`
}

type PutOptions struct {
	IfMatch      string
	IfNoneMatch  string
	ContentType  string
	MaxSnapshots int
}

const lockStripes = 64

func stripeIndex(ns, name string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ns))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(name))
	return h.Sum32() % lockStripes
}

type KVStore struct {
	root  string
	locks [lockStripes]sync.Mutex
}

func NewKVStore(dataDir string) *KVStore {
	return &KVStore{
		root: filepath.Join(dataDir, "kv"),
	}
}

func (s *KVStore) keyLock(ns, key string) *sync.Mutex {
	return &s.locks[stripeIndex(ns, key)]
}

func (s *KVStore) entryDir(ns, key string) (string, error) {
	if !config.IsValidIdentifier(ns) || !config.IsValidIdentifier(key) {
		return "", ErrInvalidKey
	}
	return filepath.Join(s.root, ns, key), nil
}

func (s *KVStore) readMetaUnlocked(dir string) (*KVMeta, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var m KVMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("corrupt meta.json: %w", err)
	}
	return &m, nil
}

func (s *KVStore) readCurrentUnlocked(dir string) ([]byte, *KVMeta, error) {
	meta, err := s.readMetaUnlocked(dir)
	if err != nil {
		return nil, nil, err
	}
	if meta.Deleted {
		return nil, meta, ErrNotFound
	}
	data, err := os.ReadFile(filepath.Join(dir, "current.bin"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, meta, ErrNotFound
		}
		return nil, nil, err
	}
	return data, meta, nil
}

func (s *KVStore) Get(ns, key string) ([]byte, *KVMeta, error) {
	return s.GetIfModified(ns, key, "")
}

// GetIfModified returns ErrNotModified with metadata (without reading current.bin)
// when ifNoneMatch matches the stored entry.
func (s *KVStore) GetIfModified(ns, key, ifNoneMatch string) ([]byte, *KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, nil, err
	}
	mu := s.keyLock(ns, key)
	mu.Lock()
	defer mu.Unlock()

	if inm := strings.TrimSpace(ifNoneMatch); inm != "" {
		meta, err := s.readMetaUnlocked(dir)
		if err != nil {
			return nil, nil, err
		}
		if meta.Deleted {
			return nil, meta, ErrNotFound
		}
		if MatchesCondition(inm, meta) {
			return nil, meta, ErrNotModified
		}
	}
	return s.readCurrentUnlocked(dir)
}

func (s *KVStore) Head(ns, key string) (*KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, err
	}
	mu := s.keyLock(ns, key)
	mu.Lock()
	defer mu.Unlock()
	meta, err := s.readMetaUnlocked(dir)
	if err != nil {
		return nil, err
	}
	if meta.Deleted {
		return nil, ErrNotFound
	}
	return meta, nil
}

func (s *KVStore) List(ns string) ([]KVMeta, error) {
	if !config.IsValidIdentifier(ns) {
		return nil, ErrInvalidKey
	}
	nsDir := filepath.Join(s.root, ns)
	entries, err := os.ReadDir(nsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []KVMeta{}, nil
		}
		return nil, err
	}
	out := make([]KVMeta, 0, len(entries))
	for _, ent := range entries {
		if !ent.IsDir() || !config.IsValidIdentifier(ent.Name()) {
			continue
		}
		meta, err := s.Head(ns, ent.Name())
		if err != nil {
			continue
		}
		out = append(out, *meta)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// Put writes a new value with optional CAS preconditions.
// On ErrPreconditionFailed, it also returns the current stored bytes and metadata (if any)
// so callers can merge and retry without an extra round-trip.
func (s *KVStore) Put(ns, key string, data []byte, opts PutOptions) (*KVMeta, []byte, *KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, nil, nil, err
	}
	mu := s.keyLock(ns, key)
	mu.Lock()
	defer mu.Unlock()

	existingData, existingMeta, readErr := s.readCurrentUnlocked(dir)
	if readErr != nil && !errors.Is(readErr, ErrNotFound) {
		return nil, nil, nil, readErr
	}
	hasLive := readErr == nil

	ifMatch := strings.TrimSpace(opts.IfMatch)
	ifNoneMatch := strings.TrimSpace(opts.IfNoneMatch)

	if ifNoneMatch != "" && hasLive && MatchesCondition(ifNoneMatch, existingMeta) {
		return nil, existingData, existingMeta, ErrPreconditionFailed
	}
	if ifMatch != "" {
		if !hasLive || !MatchesCondition(ifMatch, existingMeta) {
			if hasLive {
				return nil, existingData, existingMeta, ErrPreconditionFailed
			}
			return nil, nil, nil, ErrPreconditionFailed
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, nil, err
	}

	// Archive previous live snapshot before overwriting.
	if hasLive && opts.MaxSnapshots > 0 {
		_ = writeGzipSnapshot(filepath.Join(dir, "snapshots"), existingMeta.Revision, existingData, opts.MaxSnapshots)
	}

	var nextRev uint64 = 1
	if existingMeta != nil {
		nextRev = existingMeta.Revision + 1
	}

	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	ct := strings.TrimSpace(opts.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	now := time.Now().UnixMilli()
	newMeta := &KVMeta{
		Namespace:   ns,
		Key:         key,
		Revision:    nextRev,
		ETag:        fmt.Sprintf(`"%d-%s"`, nextRev, sumHex[:16]),
		SHA256:      sumHex,
		ContentType: ct,
		Size:        int64(len(data)),
		UpdatedAt:   now,
	}

	if err := fsutil.WriteFileAtomic(filepath.Join(dir, "current.bin"), data, 0o600); err != nil {
		return nil, nil, nil, err
	}
	metaBytes, err := json.Marshal(newMeta)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
		return nil, nil, nil, err
	}
	return newMeta, nil, nil, nil
}

func (s *KVStore) Delete(ns, key, ifMatch string, maxSnapshots int) (*KVMeta, []byte, *KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, nil, nil, err
	}
	mu := s.keyLock(ns, key)
	mu.Lock()
	defer mu.Unlock()

	existingData, existingMeta, err := s.readCurrentUnlocked(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch != "" && ifMatch != "*" && !MatchesCondition(ifMatch, existingMeta) {
		return nil, existingData, existingMeta, ErrPreconditionFailed
	}

	if maxSnapshots > 0 {
		_ = writeGzipSnapshot(filepath.Join(dir, "snapshots"), existingMeta.Revision, existingData, maxSnapshots)
	}

	deletedMeta := &KVMeta{
		Namespace: ns,
		Key:       key,
		Revision:  existingMeta.Revision + 1,
		UpdatedAt: time.Now().UnixMilli(),
		Deleted:   true,
	}
	metaBytes, err := json.Marshal(deletedMeta)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
		return nil, nil, nil, err
	}
	_ = os.Remove(filepath.Join(dir, "current.bin"))
	return deletedMeta, nil, nil, nil
}

// MatchesCondition checks whether an If-Match or If-None-Match header value matches meta.
// Supports quoted ETag, weak ETag, unquoted ETag, comma-separated list, or bare revision number.
func MatchesCondition(headerVal string, meta *KVMeta) bool {
	if meta == nil {
		return false
	}
	revStr := strconv.FormatUint(meta.Revision, 10)
	unquotedETag := strings.Trim(meta.ETag, `"`)
	for _, part := range strings.Split(headerVal, ",") {
		cand := strings.TrimSpace(part)
		if cand == "" {
			continue
		}
		if cand == "*" {
			return true
		}
		cand = strings.TrimPrefix(cand, "W/")
		if cand == meta.ETag || strings.Trim(cand, `"`) == unquotedETag || strings.Trim(cand, `"`) == revStr {
			return true
		}
	}
	return false
}

func writeGzipSnapshot(snapDir string, rev uint64, data []byte, maxKeep int) error {
	if maxKeep <= 0 {
		return nil
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(data); err != nil {
		_ = gz.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	name := fmt.Sprintf("rev-%010d-%d.bin.gz", rev, time.Now().UnixMilli())
	if err := fsutil.WriteFileAtomic(filepath.Join(snapDir, name), compressed.Bytes(), 0o600); err != nil {
		return err
	}

	// Prune old snapshots beyond maxKeep.
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "rev-") && strings.HasSuffix(e.Name(), ".bin.gz") {
			names = append(names, e.Name())
		}
	}
	if len(names) <= maxKeep {
		return nil
	}
	sort.Strings(names)
	for _, old := range names[:len(names)-maxKeep] {
		_ = os.Remove(filepath.Join(snapDir, old))
	}
	return nil
}
