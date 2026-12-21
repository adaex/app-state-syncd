package storage

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

func TestKVStoreLifecycleCASAndSnapshots(t *testing.T) {
	dir := t.TempDir()
	kv := NewKVStore(dir)

	if _, _, err := kv.Get("app1", "state"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// If-Match: * must fail on missing key
	if _, _, _, err := kv.Put("app1", "state", []byte(`{"v":0}`), PutOptions{IfMatch: "*"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected If-Match:* on missing key to fail with ErrPreconditionFailed, got %v", err)
	}

	// Initial create with If-None-Match: *
	m1, _, _, err := kv.Put("app1", "state", []byte(`{"v":1}`), PutOptions{
		IfNoneMatch:  "*",
		ContentType:  "application/json",
		MaxSnapshots: 2,
	})
	if err != nil {
		t.Fatalf("initial put failed: %v", err)
	}
	if m1.Revision != 1 {
		t.Fatalf("expected revision 1, got %d", m1.Revision)
	}

	// Duplicate If-None-Match: * must fail with 412 and return current data
	_, conflictData, conflictMeta, err := kv.Put("app1", "state", []byte(`{"v":99}`), PutOptions{
		IfNoneMatch: "*",
	})
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed, got %v", err)
	}
	if string(conflictData) != `{"v":1}` || conflictMeta.Revision != 1 {
		t.Fatalf("unexpected conflict payload: %q rev=%v", conflictData, conflictMeta)
	}

	// Update with stale If-Match must fail
	if _, _, _, err := kv.Put("app1", "state", []byte(`{"v":2}`), PutOptions{IfMatch: "99"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected stale If-Match to fail, got %v", err)
	}

	// Update with matching revision / ETag succeeds and rotates snapshots
	m2, _, _, err := kv.Put("app1", "state", []byte(`{"v":2}`), PutOptions{IfMatch: m1.ETag, MaxSnapshots: 2})
	if err != nil || m2.Revision != 2 {
		t.Fatalf("put v2 failed: %v meta=%+v", err, m2)
	}
	m3, _, _, err := kv.Put("app1", "state", []byte(`{"v":3}`), PutOptions{IfMatch: "2", MaxSnapshots: 2})
	if err != nil || m3.Revision != 3 {
		t.Fatalf("put v3 failed: %v meta=%+v", err, m3)
	}
	m4, _, _, err := kv.Put("app1", "state", []byte(`{"v":4}`), PutOptions{IfMatch: "3", MaxSnapshots: 2})
	if err != nil || m4.Revision != 4 {
		t.Fatalf("put v4 failed: %v meta=%+v", err, m4)
	}

	// Verify only 2 snapshots retained (rev 2 and rev 3) and readable via gzip
	snapDir := filepath.Join(dir, "kv", "app1", "state", "snapshots")
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		t.Fatalf("read snap dir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(entries))
	}
	f, err := os.Open(filepath.Join(snapDir, entries[1].Name()))
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gz.Close()
	snapBytes, _ := io.ReadAll(gz)
	if !bytes.Equal(snapBytes, []byte(`{"v":3}`)) {
		t.Fatalf("expected latest snapshot to be v3, got %q", snapBytes)
	}

	// Delete preserves monotonic revision on recreate
	delMeta, _, _, err := kv.Delete("app1", "state", strconv.FormatUint(m4.Revision, 10), 2)
	if err != nil || !delMeta.Deleted || delMeta.Revision != 5 {
		t.Fatalf("delete failed: %v meta=%+v", err, delMeta)
	}
	if _, _, err := kv.Get("app1", "state"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	m6, _, _, err := kv.Put("app1", "state", []byte(`{"v":6}`), PutOptions{IfNoneMatch: "*", MaxSnapshots: 2})
	if err != nil || m6.Revision != 6 {
		t.Fatalf("recreate expected rev 6, got %+v err=%v", m6, err)
	}
}

func TestKVStoreRejectsPathTraversal(t *testing.T) {
	kv := NewKVStore(t.TempDir())
	for _, bad := range []string{"..", "../x", "a/b", ".hidden", ""} {
		if _, _, err := kv.Get("app", bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for key %q, got %v", bad, err)
		}
		if _, _, err := kv.Get(bad, "state"); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for ns %q, got %v", bad, err)
		}
	}
}

func TestKVStoreConcurrentCAS(t *testing.T) {
	kv := NewKVStore(t.TempDir())
	m0, _, _, err := kv.Put("app", "counter", []byte("0"), PutOptions{IfNoneMatch: "*"})
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}

	const workers = 12
	var successes atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			_, _, _, err := kv.Put("app", "counter", []byte(strconv.Itoa(id)), PutOptions{
				IfMatch: m0.ETag,
			})
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrPreconditionFailed) {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 CAS winner, got %d", successes.Load())
	}
}
