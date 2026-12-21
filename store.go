package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errNotFound           = errors.New("not found")
	errNotModified        = errors.New("not modified")
	errPreconditionFailed = errors.New("precondition failed")
	errInvalidKey         = errors.New("invalid identifier")
	validNameRe           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

func isValidIdentifier(s string) bool {
	return validNameRe.MatchString(s) && !strings.Contains(s, "..")
}

type KVMeta struct {
	Namespace   string `json:"namespace"`
	Key         string `json:"key"`
	Revision    uint64 `json:"revision"`
	ETag        string `json:"etag"`
	SHA256      string `json:"sha256"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	UpdatedAt   int64  `json:"updated_at"`
}

type PutOptions struct {
	IfMatch      string
	IfNoneMatch  string
	ContentType  string
	MaxSnapshots int
}

type KVStore struct {
	root  string
	mu    sync.Mutex
	nowFn func() time.Time
}

func newKVStore(dataDir string) *KVStore {
	return &KVStore{
		root:  filepath.Join(dataDir, "kv"),
		nowFn: time.Now,
	}
}

func (s *KVStore) entryDir(ns, key string) (string, error) {
	if !isValidIdentifier(ns) || !isValidIdentifier(key) {
		return "", errInvalidKey
	}
	return filepath.Join(s.root, ns, key), nil
}

func (s *KVStore) readMetaUnlocked(dir string) (*KVMeta, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errNotFound
		}
		return nil, err
	}
	var m KVMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("corrupt meta.json: %w", err)
	}
	return &m, nil
}

func (s *KVStore) readDataUnlocked(dir string, meta *KVMeta) ([]byte, *KVMeta, error) {
	data, err := os.ReadFile(filepath.Join(dir, "current.bin"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, meta, errNotFound
		}
		return nil, nil, err
	}
	return data, meta, nil
}

func (s *KVStore) GetIfModified(ns, key, ifNoneMatch string) ([]byte, *KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	meta, err := s.readMetaUnlocked(dir)
	if err != nil {
		return nil, nil, err
	}
	if inm := strings.TrimSpace(ifNoneMatch); inm != "" && etagMatches(inm, meta) {
		if _, err := os.Stat(filepath.Join(dir, "current.bin")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, meta, errNotFound
			}
			return nil, nil, err
		}
		return nil, meta, errNotModified
	}
	return s.readDataUnlocked(dir, meta)
}

// Put writes a new value with optional CAS preconditions.
// On errPreconditionFailed, it also returns the current stored bytes and metadata (if any)
// so callers can merge and retry without an extra round-trip.
func (s *KVStore) Put(ns, key string, data []byte, opts PutOptions) (*KVMeta, []byte, *KVMeta, error) {
	dir, err := s.entryDir(ns, key)
	if err != nil {
		return nil, nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	currentPath := filepath.Join(dir, "current.bin")
	existingMeta, metaErr := s.readMetaUnlocked(dir)
	if metaErr != nil && !errors.Is(metaErr, errNotFound) {
		return nil, nil, nil, metaErr
	}
	hasLive := false
	if metaErr == nil {
		if _, err := os.Stat(currentPath); err == nil {
			hasLive = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, err
		}
	}

	ifMatch := strings.TrimSpace(opts.IfMatch)
	ifNoneMatch := strings.TrimSpace(opts.IfNoneMatch)

	conflict := func() (*KVMeta, []byte, *KVMeta, error) {
		existingData, _, err := s.readDataUnlocked(dir, existingMeta)
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, existingData, existingMeta, errPreconditionFailed
	}

	if ifNoneMatch != "" && hasLive && etagMatches(ifNoneMatch, existingMeta) {
		return conflict()
	}
	if ifMatch != "" {
		if !hasLive {
			return nil, nil, nil, errPreconditionFailed
		}
		if !etagMatches(ifMatch, existingMeta) {
			return conflict()
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, nil, err
	}

	now := s.nowFn()
	if hasLive && opts.MaxSnapshots > 0 {
		_ = archiveHourlySnapshot(filepath.Join(dir, "snapshots"), currentPath, opts.MaxSnapshots, now)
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
	newMeta := &KVMeta{
		Namespace:   ns,
		Key:         key,
		Revision:    nextRev,
		ETag:        fmt.Sprintf(`"%d-%s"`, nextRev, sumHex[:16]),
		SHA256:      sumHex,
		ContentType: ct,
		Size:        int64(len(data)),
		UpdatedAt:   now.UnixMilli(),
	}

	if err := writeFileAtomic(currentPath, data, 0o600); err != nil {
		return nil, nil, nil, err
	}
	metaBytes, err := json.Marshal(newMeta)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := writeFileAtomic(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
		return nil, nil, nil, err
	}
	return newMeta, nil, nil, nil
}

func etagMatches(cond string, meta *KVMeta) bool {
	if meta == nil {
		return false
	}
	revStr := strconv.FormatUint(meta.Revision, 10)
	unquotedETag := strings.Trim(meta.ETag, `"`)
	for _, part := range strings.Split(cond, ",") {
		c := strings.TrimSpace(part)
		if c == "" {
			continue
		}
		if c == "*" {
			return true
		}
		c = strings.TrimPrefix(c, "W/")
		if c == meta.ETag || strings.Trim(c, `"`) == unquotedETag || strings.Trim(c, `"`) == revStr {
			return true
		}
	}
	return false
}

// archiveHourlySnapshot saves the first overwritten state of each UTC hour
// (snap-YYYY-MM-DD-HH.bin.gz), keeping up to maxKeep active-hour snapshots.
func archiveHourlySnapshot(snapDir, srcPath string, maxKeep int, now time.Time) error {
	target := filepath.Join(snapDir, "snap-"+now.UTC().Format("2006-01-02-15")+".bin.gz")
	if _, err := os.Stat(target); err == nil {
		return nil
	}

	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.Copy(gz, src); err != nil {
		_ = gz.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := writeFileAtomic(target, compressed.Bytes(), 0o600); err != nil {
		return err
	}

	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "snap-") && strings.HasSuffix(e.Name(), ".bin.gz") {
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

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
