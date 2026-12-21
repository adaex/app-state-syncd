package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
)

func TestLogStoreAppendReadAndCompaction(t *testing.T) {
	ls := NewLogStore(t.TempDir())

	res0, err := ls.ReadSince("app", "events", 0, 10)
	if err != nil || len(res0.Events) != 0 || res0.LastSeq != 0 {
		t.Fatalf("unexpected empty read: %+v err=%v", res0, err)
	}

	first, last, err := ls.Append("app", "events", []json.RawMessage{
		json.RawMessage(`{"a":1}`),
		json.RawMessage(`{"a":2}`),
	}, 5)
	if err != nil || first != 1 || last != 2 {
		t.Fatalf("append batch failed: first=%d last=%d err=%v", first, last, err)
	}

	res1, err := ls.ReadSince("app", "events", 0, 1)
	if err != nil || len(res1.Events) != 1 || !res1.HasMore || res1.Events[0].Seq != 1 {
		t.Fatalf("paged read failed: %+v err=%v", res1, err)
	}

	res2, err := ls.ReadSince("app", "events", 1, 10)
	if err != nil || len(res2.Events) != 1 || res2.HasMore || res2.Events[0].Seq != 2 {
		t.Fatalf("incremental read failed: %+v err=%v", res2, err)
	}

	// Trigger compaction beyond maxEvents (5)
	for i := 3; i <= 10; i++ {
		_, _, err := ls.Append("app", "events", []json.RawMessage{
			json.RawMessage(fmt.Sprintf(`{"a":%d}`, i)),
		}, 5)
		if err != nil {
			t.Fatalf("append %d failed: %v", i, err)
		}
	}
	resAll, err := ls.ReadSince("app", "events", 0, 100)
	if err != nil {
		t.Fatalf("read after compact failed: %v", err)
	}
	if resAll.LastSeq != 10 || len(resAll.Events) > 6 {
		t.Fatalf("expected compacted events <=6 and last_seq=10, got len=%d last=%d", len(resAll.Events), resAll.LastSeq)
	}
}

func TestLogStoreConcurrentAppend(t *testing.T) {
	ls := NewLogStore(t.TempDir())
	var wg sync.WaitGroup
	const n = 20
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			if _, _, err := ls.Append("app", "concurrent", []json.RawMessage{
				json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)),
			}, 1000); err != nil {
				t.Errorf("concurrent append %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	res, err := ls.ReadSince("app", "concurrent", 0, 100)
	if err != nil || len(res.Events) != n || res.LastSeq != n {
		t.Fatalf("expected %d events, got len=%d last=%d err=%v", n, len(res.Events), res.LastSeq, err)
	}
}

func TestLogStoreReadsLargeEventBeyond4MiB(t *testing.T) {
	ls := NewLogStore(t.TempDir())
	bigValue := bytes.Repeat([]byte("x"), 4*1024*1024)
	payload := append(append([]byte(`{"blob":"`), bigValue...), []byte(`"}`)...)

	first, last, err := ls.Append("app", "large", []json.RawMessage{payload}, 10)
	if err != nil || first != 1 || last != 1 {
		t.Fatalf("append large event failed: first=%d last=%d err=%v", first, last, err)
	}

	res, err := ls.ReadSince("app", "large", 0, 10)
	if err != nil {
		t.Fatalf("read large event failed: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Seq != 1 || len(res.Events[0].Data) < 4*1024*1024 {
		t.Fatalf("unexpected large read result: len=%d", len(res.Events))
	}
}
