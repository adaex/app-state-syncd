package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "master-secret-token-000000"

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if _, err := generateSelfSignedCert(certFile, keyFile, []string{"127.0.0.1"}, 30); err != nil {
		t.Fatalf("gen cert: %v", err)
	}
	cfg := &Config{
		Listen:       "127.0.0.1:0",
		DataDir:      filepath.Join(dir, "data"),
		TLS:          TLSConfig{CertFile: certFile, KeyFile: keyFile},
		Tokens:       []string{testToken},
		MaxBodyBytes: 1024,
		MaxSnapshots: 2,
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatalf("validate cfg: %v", err)
	}
	srv := newServer(cfg, nil)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, ts
}

func doReq(t *testing.T, method, url, token string, body []byte, headers map[string]string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req: %v", err)
	}
	return resp
}

func TestStealthAuthAndDynamicNamespace(t *testing.T) {
	_, ts := newTestServer(t)

	for _, path := range []string{"/", "/v1/health", "/v1/kv/app/state"} {
		resp := doReq(t, http.MethodGet, ts.URL+path, "", nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("X-Error") != "" || resp.Header.Get("Cache-Control") != "" {
			t.Fatalf("unauthenticated %s expected stealth 404, got %d err=%q cc=%q", path, resp.StatusCode, resp.Header.Get("X-Error"), resp.Header.Get("Cache-Control"))
		}
	}

	resp := doReq(t, http.MethodGet, ts.URL+"/v1/health", "wrong-token-1234567890", nil, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong token expected 404, got %d", resp.StatusCode)
	}

	resp = doReq(t, http.MethodGet, ts.URL+"/v1/health", testToken, nil, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health expected 200, got %d", resp.StatusCode)
	}

	// Path traversal / invalid identifier rejected with 404
	for _, bad := range []string{"/v1/kv/../state", "/v1/kv/app/.hidden", "/v1/kv/onlyns"} {
		r := doReq(t, http.MethodGet, ts.URL+bad, testToken, nil, nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("bad path %s expected 404, got %d", bad, r.StatusCode)
		}
	}
}

func TestKVEndToEndCASAndBodyLimit(t *testing.T) {
	srv, ts := newTestServer(t)
	url := ts.URL + "/v1/kv/demo/state"

	// Missing key returns 404 + X-Error: not_found
	r := doReq(t, http.MethodGet, url, testToken, nil, nil)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotFound || r.Header.Get("X-Error") != "not_found" {
		t.Fatalf("expected 404 not_found, got %d err=%q", r.StatusCode, r.Header.Get("X-Error"))
	}

	// If-Match on missing key returns 412 + X-Error: not_found
	for _, im := range []string{"*", `"1-deadbeef"`} {
		r = doReq(t, http.MethodPut, url, testToken, []byte(`{"ep":0}`), map[string]string{"If-Match": im})
		_ = r.Body.Close()
		if r.StatusCode != http.StatusPreconditionFailed || r.Header.Get("X-Error") != "not_found" {
			t.Fatalf("If-Match=%s on missing key expected 412 not_found, got %d err=%q", im, r.StatusCode, r.Header.Get("X-Error"))
		}
	}

	// Initial create with If-None-Match: *
	r = doReq(t, http.MethodPut, url, testToken, []byte(`{"ep":1}`), map[string]string{"If-None-Match": "*"})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("X-Revision") != "1" {
		t.Fatalf("create failed: %d rev=%q", r.StatusCode, r.Header.Get("X-Revision"))
	}
	etag1 := r.Header.Get("ETag")

	// GET with matching If-None-Match (exact, weak, comma-separated, unquoted) -> 304
	unquoted1 := strings.Trim(etag1, `"`)
	for _, inm := range []string{etag1, "W/" + etag1, `"0-other", ` + etag1, unquoted1} {
		r = doReq(t, http.MethodGet, url, testToken, nil, map[string]string{"If-None-Match": inm})
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotModified {
			t.Fatalf("If-None-Match=%s expected 304, got %d", inm, r.StatusCode)
		}
	}

	// Orphaned meta.json without current.bin must return 404 even with matching If-None-Match
	orphDir := filepath.Join(srv.cfg.DataDir, "kv", "demo", "orphaned")
	if err := os.MkdirAll(orphDir, 0o700); err != nil {
		t.Fatalf("mkdir orphan: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphDir, "meta.json"), []byte(`{"namespace":"demo","key":"orphaned","revision":1,"etag":"\"1-abcd\""}`), 0o600); err != nil {
		t.Fatalf("write orphan meta: %v", err)
	}
	r = doReq(t, http.MethodGet, ts.URL+"/v1/kv/demo/orphaned", testToken, nil, map[string]string{"If-None-Match": `"1-abcd"`})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotFound || r.Header.Get("X-Error") != "not_found" {
		t.Fatalf("orphaned meta expected 404 not_found, got %d err=%q", r.StatusCode, r.Header.Get("X-Error"))
	}

	// Update with valid If-Match
	r = doReq(t, http.MethodPut, url, testToken, []byte(`{"ep":2}`), map[string]string{"If-Match": etag1})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("X-Revision") != "2" {
		t.Fatalf("update failed: %d rev=%q", r.StatusCode, r.Header.Get("X-Revision"))
	}

	// Stale If-Match returns 412 with latest body and revision
	r = doReq(t, http.MethodPut, url, testToken, []byte(`{"ep":99}`), map[string]string{"If-Match": etag1})
	conflictBody, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusPreconditionFailed || r.Header.Get("X-Revision") != "2" || string(conflictBody) != `{"ep":2}` {
		t.Fatalf("unexpected 412: status=%d rev=%q body=%q", r.StatusCode, r.Header.Get("X-Revision"), conflictBody)
	}

	// Oversized payload returns 413
	r = doReq(t, http.MethodPut, url, testToken, bytes.Repeat([]byte("a"), 2048), nil)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", r.StatusCode)
	}
}

func TestHourlySnapshotDeduplicationAndPruning(t *testing.T) {
	dir := t.TempDir()
	kv := newKVStore(dir)
	curTime := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	kv.nowFn = func() time.Time { return curTime }

	// Hour 10: initial write (no snapshot yet)
	if _, _, _, err := kv.Put("app", "state", []byte(`{"v":1}`), PutOptions{MaxSnapshots: 2}); err != nil {
		t.Fatalf("put v1: %v", err)
	}
	// Hour 10 second & third writes: only the first overwrite captures v1 into snap-2026-12-22-10.bin.gz
	curTime = curTime.Add(5 * time.Minute)
	if _, _, _, err := kv.Put("app", "state", []byte(`{"v":2}`), PutOptions{MaxSnapshots: 2}); err != nil {
		t.Fatalf("put v2: %v", err)
	}
	curTime = curTime.Add(5 * time.Minute)
	if _, _, _, err := kv.Put("app", "state", []byte(`{"v":3}`), PutOptions{MaxSnapshots: 2}); err != nil {
		t.Fatalf("put v3: %v", err)
	}

	// Hour 11 & Hour 12 writes: capture two more hourly snapshots and prune hour 10 (maxKeep=2)
	curTime = time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	if _, _, _, err := kv.Put("app", "state", []byte(`{"v":4}`), PutOptions{MaxSnapshots: 2}); err != nil {
		t.Fatalf("put v4: %v", err)
	}
	curTime = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if _, _, _, err := kv.Put("app", "state", []byte(`{"v":5}`), PutOptions{MaxSnapshots: 2}); err != nil {
		t.Fatalf("put v5: %v", err)
	}

	snapDir := filepath.Join(dir, "kv", "app", "state", "snapshots")
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		t.Fatalf("read snap dir: %v", err)
	}
	if len(entries) != 2 || entries[0].Name() != "snap-2026-12-22-11.bin.gz" || entries[1].Name() != "snap-2026-12-22-12.bin.gz" {
		t.Fatalf("unexpected snapshots: %v", entries)
	}

	// Verify hour-11 snapshot preserved v3 (the last clean state before hour-11 overwrite)
	f, err := os.Open(filepath.Join(snapDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("open snap: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gz.Close()
	got, _ := io.ReadAll(gz)
	if string(got) != `{"v":3}` {
		t.Fatalf("expected hour-11 snapshot to contain v3, got %q", got)
	}
}

func TestKVStoreConcurrentCAS(t *testing.T) {
	kv := newKVStore(t.TempDir())
	m0, _, _, err := kv.Put("app", "counter", []byte("0"), PutOptions{IfNoneMatch: "*"})
	if err != nil {
		t.Fatalf("init: %v", err)
	}

	const workers = 12
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			_, _, _, err := kv.Put("app", "counter", []byte(strconv.Itoa(id)), PutOptions{IfMatch: m0.ETag})
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, errPreconditionFailed) {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected 1 CAS winner, got %d", wins.Load())
	}
}

func TestSelfSignedTLSFingerprintPinning(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	expectedFP, err := generateSelfSignedCert(certFile, keyFile, []string{"127.0.0.1"}, 30)
	if err != nil {
		t.Fatalf("gen cert: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}

	cfg := &Config{
		DataDir: filepath.Join(dir, "data"),
		TLS:     TLSConfig{CertFile: certFile, KeyFile: keyFile},
		Tokens:  []string{testToken},
	}
	_ = cfg.normalizeAndValidate()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	httpSrv := &http.Server{Handler: newServer(cfg, nil)}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					if len(rawCerts) == 0 || !strings.EqualFold(fingerprintDER(rawCerts[0]), expectedFP) {
						return errors.New("fingerprint mismatch")
					}
					return nil
				},
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+ln.Addr().String()+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("pinned tls request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}
