package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adaex/app-state-syncd/internal/config"
	"github.com/adaex/app-state-syncd/internal/tlsutil"
)

const (
	masterTok = "master-secret-token-000000"
	alphaTok  = "alpha-secret-token-123456"
	betaTok   = "beta-secret-token-987654"
	proxyTok  = "proxy-secret-token-555555"
)

func newTestServer(t *testing.T, failLimit int) (*Server, *httptest.Server, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if _, err := tlsutil.GenerateSelfSignedCert(certFile, keyFile, []string{"127.0.0.1"}, 30); err != nil {
		t.Fatalf("gen cert: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.Header().Set("X-Upstream-Auth", r.Header.Get("Authorization"))
		w.Header().Set("X-Upstream-XFF", r.Header.Get("X-Forwarded-For"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	t.Cleanup(upstream.Close)

	cfg := &config.Config{
		Listen:          "127.0.0.1:0",
		DataDir:         filepath.Join(dir, "data"),
		TLS:             config.TLSConfig{CertFile: certFile, KeyFile: keyFile},
		Tokens:          []string{masterTok},
		AuthFailLimit:   failLimit,
		AuthFailWindowS: 60,
		Namespaces: map[string]config.NamespaceConfig{
			"alpha": {
				Tokens:       []string{alphaTok},
				MaxBodyBytes: 1024,
				MaxSnapshots: 5,
			},
			"beta": {
				Tokens:       []string{betaTok},
				MaxBodyBytes: 1024,
			},
		},
		Proxies: map[string]config.ProxyConfig{
			"tool": {
				Upstream: upstream.URL,
				Tokens:   []string{proxyTok},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate cfg: %v", err)
	}

	srv := New(cfg, nil)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, ts, cfg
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

func TestStealthAuthGlobalAndScopedTokens(t *testing.T) {
	_, ts, _ := newTestServer(t, 30)

	// Unauthenticated requests return stealth 404 without leaking JSON errors
	for _, path := range []string{"/", "/v1/health", "/v1/kv/alpha/state", "/v1/kv/dynamic-app/state", "/proxy/tool/ping"} {
		resp := doReq(t, http.MethodGet, ts.URL+path, "", nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("path %s expected 404, got %d", path, resp.StatusCode)
		}
		if resp.Header.Get("X-Error") != "" {
			t.Fatalf("unauthenticated 404 should not leak X-Error header on %s", path)
		}
	}

	// Cross-namespace and dynamic-namespace access by scoped token must be rejected with 404
	for _, path := range []string{"/v1/kv/alpha/state", "/v1/kv/dynamic-app/state"} {
		resp := doReq(t, http.MethodGet, ts.URL+path, betaTok, nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("scoped token on %s expected 404, got %d", path, resp.StatusCode)
		}
	}

	// Top-level master token can access any valid dynamic namespace without pre-registration
	resp := doReq(t, http.MethodPut, ts.URL+"/v1/kv/dynamic-app/state", masterTok, []byte(`{"ok":true}`), map[string]string{
		"If-None-Match": "*",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("master token dynamic namespace put expected 200, got %d", resp.StatusCode)
	}
	resp = doReq(t, http.MethodGet, ts.URL+"/v1/kv/dynamic-app/state", masterTok, nil, nil)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("master token dynamic namespace get failed: status=%d body=%q", resp.StatusCode, body)
	}

	// Valid tokens pass /v1/health
	for _, tok := range []string{masterTok, alphaTok} {
		resp = doReq(t, http.MethodGet, ts.URL+"/v1/health", tok, nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("health expected 200, got %d", resp.StatusCode)
		}
	}
}

func TestKVEndToEndAndCASConflictPayload(t *testing.T) {
	_, ts, _ := newTestServer(t, 30)
	url := ts.URL + "/v1/kv/alpha/state"

	// Authenticated missing key returns 404 with X-Error: not_found
	r := doReq(t, http.MethodGet, url, alphaTok, nil, nil)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotFound || r.Header.Get("X-Error") != "not_found" {
		t.Fatalf("expected authenticated 404 not_found, got %d err=%q", r.StatusCode, r.Header.Get("X-Error"))
	}

	// PUT with If-Match on missing key returns 412 with unambiguous X-Error: not_found
	r = doReq(t, http.MethodPut, url, alphaTok, []byte(`{"ep":0}`), map[string]string{"If-Match": `"1-deadbeef"`})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusPreconditionFailed || r.Header.Get("X-Error") != "not_found" {
		t.Fatalf("expected missing-key If-Match 412 not_found, got %d err=%q", r.StatusCode, r.Header.Get("X-Error"))
	}

	// Create with If-None-Match: *
	r = doReq(t, http.MethodPut, url, alphaTok, []byte(`{"ep":1}`), map[string]string{
		"Content-Type":  "application/json",
		"If-None-Match": "*",
	})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("create failed: %d", r.StatusCode)
	}
	etag1 := r.Header.Get("ETag")
	if r.Header.Get("X-Revision") != "1" || etag1 == "" {
		t.Fatalf("unexpected meta headers: rev=%q etag=%q", r.Header.Get("X-Revision"), etag1)
	}

	// GET with matching If-None-Match -> 304 Not Modified
	r = doReq(t, http.MethodGet, url, alphaTok, nil, map[string]string{"If-None-Match": etag1})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", r.StatusCode)
	}

	// HEAD returns metadata headers and Content-Length without body
	r = doReq(t, http.MethodHead, url, alphaTok, nil, nil)
	headBody, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("ETag") != etag1 || r.Header.Get("Content-Length") != "8" || len(headBody) != 0 {
		t.Fatalf("unexpected HEAD response: status=%d etag=%q cl=%q bodyLen=%d",
			r.StatusCode, r.Header.Get("ETag"), r.Header.Get("Content-Length"), len(headBody))
	}

	// Update with valid If-Match
	r = doReq(t, http.MethodPut, url, alphaTok, []byte(`{"ep":2}`), map[string]string{"If-Match": etag1})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("X-Revision") != "2" {
		t.Fatalf("update failed: status=%d rev=%q", r.StatusCode, r.Header.Get("X-Revision"))
	}

	// Stale If-Match returns 412 with latest body and revision
	r = doReq(t, http.MethodPut, url, alphaTok, []byte(`{"ep":99}`), map[string]string{"If-Match": etag1})
	conflictBody, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusPreconditionFailed || r.Header.Get("X-Revision") != "2" || string(conflictBody) != `{"ep":2}` {
		t.Fatalf("unexpected 412 response: status=%d rev=%q body=%q", r.StatusCode, r.Header.Get("X-Revision"), conflictBody)
	}

	// Oversized payload respects namespace MaxBodyBytes (1024) even for master token
	big := bytes.Repeat([]byte("a"), 2048)
	r = doReq(t, http.MethodPut, url, masterTok, big, nil)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", r.StatusCode)
	}
}

func TestProxyAndRateLimit(t *testing.T) {
	srv, ts, cfg := newTestServer(t, 3)

	// Both proxy-scoped token and master token can access declared proxy
	for _, tok := range []string{proxyTok, masterTok} {
		r := doReq(t, http.MethodGet, ts.URL+"/proxy/tool/hello/world", tok, nil, map[string]string{
			"X-Forwarded-For": "1.2.3.4",
		})
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || string(body) != "proxied-ok" {
			t.Fatalf("proxy failed: %d %q", r.StatusCode, body)
		}
		if r.Header.Get("X-Upstream-Path") != "/hello/world" || r.Header.Get("X-Upstream-Auth") != "" {
			t.Fatalf("unexpected proxy headers: path=%q auth=%q", r.Header.Get("X-Upstream-Path"), r.Header.Get("X-Upstream-Auth"))
		}
		if strings.Contains(r.Header.Get("X-Upstream-XFF"), "1.2.3.4") {
			t.Fatalf("spoofed X-Forwarded-For leaked to upstream: %q", r.Header.Get("X-Upstream-XFF"))
		}
		if cc := r.Header.Values("Cache-Control"); len(cc) != 1 || cc[0] != "public, max-age=60" {
			t.Fatalf("proxy polluted upstream Cache-Control: %v", cc)
		}
	}

	// Exhaust AuthFailLimit (3) with bad tokens, then even valid token gets stealth 404 until window expires
	for i := 0; i < 3; i++ {
		bad := doReq(t, http.MethodGet, ts.URL+"/v1/health", "wrong-token-000000000000", nil, nil)
		_ = bad.Body.Close()
	}
	srv.Reload(cfg)
	blocked := doReq(t, http.MethodGet, ts.URL+"/v1/health", masterTok, nil, nil)
	_ = blocked.Body.Close()
	if blocked.StatusCode != http.StatusNotFound {
		t.Fatalf("expected IP to stay rate-limited with 404 after Reload, got %d", blocked.StatusCode)
	}
}

func TestSelfSignedTLSFingerprintPinning(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	expectedFP, err := tlsutil.GenerateSelfSignedCert(certFile, keyFile, []string{"127.0.0.1"}, 30)
	if err != nil {
		t.Fatalf("gen cert: %v", err)
	}
	reloader, err := tlsutil.NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("reloader: %v", err)
	}

	cfg := &config.Config{
		DataDir: filepath.Join(dir, "data"),
		TLS:     config.TLSConfig{CertFile: certFile, KeyFile: keyFile},
		Tokens:  []string{"test-pinned-token-123456"},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate cfg: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
	})
	httpSrv := &http.Server{Handler: New(cfg, nil)}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					if len(rawCerts) == 0 {
						return errors.New("no cert")
					}
					if !strings.EqualFold(tlsutil.FingerprintDER(rawCerts[0]), expectedFP) {
						return errors.New("fingerprint mismatch")
					}
					return nil
				},
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+ln.Addr().String()+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer test-pinned-token-123456")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("pinned tls request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over pinned TLS, got %d", resp.StatusCode)
	}
}
