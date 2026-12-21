package storage

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/adaex/app-state-syncd/internal/config"
)

type LogEvent struct {
	Seq  uint64          `json:"seq"`
	TS   int64           `json:"ts"`
	Data json.RawMessage `json:"data"`
}

type LogMeta struct {
	LastSeq   uint64 `json:"last_seq"`
	Count     int    `json:"count"`
	UpdatedAt int64  `json:"updated_at"`
}

type LogReadResult struct {
	Events  []LogEvent `json:"events"`
	LastSeq uint64     `json:"last_seq"`
	HasMore bool       `json:"has_more"`
}

type LogStore struct {
	root  string
	locks sync.Map // map[string]*sync.Mutex
}

func NewLogStore(dataDir string) *LogStore {
	return &LogStore{
		root: filepath.Join(dataDir, "log"),
	}
}

func (s *LogStore) streamLock(ns, stream string) *sync.Mutex {
	k := ns + "/" + stream
	if v, ok := s.locks.Load(k); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := s.locks.LoadOrStore(k, mu)
	return actual.(*sync.Mutex)
}

func (s *LogStore) streamDir(ns, stream string) (string, error) {
	if !config.IsValidIdentifier(ns) || !config.IsValidIdentifier(stream) {
		return "", ErrInvalidKey
	}
	return filepath.Join(s.root, ns, stream), nil
}

func (s *LogStore) readMetaUnlocked(dir string) (*LogMeta, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &LogMeta{}, nil
		}
		return nil, err
	}
	var m LogMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("corrupt log meta.json: %w", err)
	}
	return &m, nil
}

func (s *LogStore) Append(ns, stream string, payloads []json.RawMessage, maxEvents int) (firstSeq uint64, lastSeq uint64, err error) {
	if len(payloads) == 0 {
		return 0, 0, errors.New("empty events")
	}
	dir, err := s.streamDir(ns, stream)
	if err != nil {
		return 0, 0, err
	}
	mu := s.streamLock(ns, stream)
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, 0, err
	}
	meta, err := s.readMetaUnlocked(dir)
	if err != nil {
		return 0, 0, err
	}

	now := time.Now().UnixMilli()
	var buf bytes.Buffer
	firstSeq = meta.LastSeq + 1
	seq := meta.LastSeq
	for _, raw := range payloads {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || !json.Valid(trimmed) {
			return 0, 0, errors.New("invalid json event payload")
		}
		seq++
		ev := LogEvent{
			Seq:  seq,
			TS:   now,
			Data: trimmed,
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return 0, 0, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	eventsPath := filepath.Join(dir, "events.ndjson")
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return 0, 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, 0, err
	}
	if err := f.Close(); err != nil {
		return 0, 0, err
	}

	meta.LastSeq = seq
	meta.Count += len(payloads)
	meta.UpdatedAt = now

	if maxEvents > 0 && meta.Count > maxEvents+maxEvents/5 {
		if kept, err := compactNDJSON(eventsPath, maxEvents); err == nil {
			meta.Count = kept
		}
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return 0, 0, err
	}
	if err := writeFileAtomic(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
		return 0, 0, err
	}
	return firstSeq, seq, nil
}

func (s *LogStore) ReadSince(ns, stream string, sinceSeq uint64, limit int) (*LogReadResult, error) {
	dir, err := s.streamDir(ns, stream)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}

	mu := s.streamLock(ns, stream)
	mu.Lock()
	defer mu.Unlock()

	meta, err := s.readMetaUnlocked(dir)
	if err != nil {
		return nil, err
	}

	eventsPath := filepath.Join(dir, "events.ndjson")
	f, err := os.Open(eventsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &LogReadResult{
				Events:  []LogEvent{},
				LastSeq: meta.LastSeq,
				HasMore: false,
			}, nil
		}
		return nil, err
	}
	defer f.Close()

	res := &LogReadResult{
		Events:  make([]LogEvent, 0),
		LastSeq: meta.LastSeq,
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev LogEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.Seq <= sinceSeq {
			continue
		}
		if len(res.Events) >= limit {
			res.HasMore = true
			break
		}
		res.Events = append(res.Events, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

func compactNDJSON(path string, keep int) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	lines := bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))
	if len(lines) <= keep {
		return len(lines), nil
	}
	kept := lines[len(lines)-keep:]
	var out bytes.Buffer
	for _, l := range kept {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		out.Write(l)
		out.WriteByte('\n')
	}
	if err := writeFileAtomic(path, out.Bytes(), 0o600); err != nil {
		return 0, err
	}
	return len(kept), nil
}
