package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultListen       = "0.0.0.0:13346"
	defaultMaxBodyBytes = 4 * 1024 * 1024 // 4 MiB
	defaultMaxSnapshots = 72              // 72 active hours
)

var version = "0.1.0"

type Config struct {
	Listen       string    `json:"listen"`
	DataDir      string    `json:"data_dir"`
	TLS          TLSConfig `json:"tls"`
	Tokens       []string  `json:"tokens"`
	MaxBodyBytes int64     `json:"max_body_bytes,omitempty"`
	MaxSnapshots int       `json:"max_snapshots,omitempty"`
}

type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) normalizeAndValidate() error {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = defaultListen
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data_dir is required")
	}
	if strings.TrimSpace(c.TLS.CertFile) == "" || strings.TrimSpace(c.TLS.KeyFile) == "" {
		return errors.New("tls.cert_file and tls.key_file are required")
	}
	if len(c.Tokens) == 0 {
		return errors.New("at least one token is required")
	}
	clean := make([]string, 0, len(c.Tokens))
	for _, tok := range c.Tokens {
		t := strings.TrimSpace(tok)
		if len(t) < 16 {
			return errors.New("each token must be at least 16 characters")
		}
		clean = append(clean, t)
	}
	c.Tokens = clean
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = defaultMaxBodyBytes
	}
	if c.MaxSnapshots < 0 {
		c.MaxSnapshots = 0
	} else if c.MaxSnapshots == 0 {
		c.MaxSnapshots = defaultMaxSnapshots
	}
	return nil
}

type Server struct {
	cfg    *Config
	kv     *KVStore
	logger *log.Logger
}

func newServer(cfg *Config, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{
		cfg:    cfg,
		kv:     newKVStore(cfg.DataDir),
		logger: logger,
	}
}

func (s *Server) authorized(r *http.Request) bool {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) <= 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return false
	}
	cand := []byte(strings.TrimSpace(hdr[7:]))
	if len(cand) == 0 {
		return false
	}
	matched := 0
	for _, tok := range s.cfg.Tokens {
		if subtle.ConstantTimeCompare(cand, []byte(tok)) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if !s.authorized(r) {
		writeStealthNotFound(w)
		return
	}

	path := r.URL.Path
	switch {
	case path == "/v1/health":
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case strings.HasPrefix(path, "/v1/kv/"):
		s.handleKV(w, r)

	default:
		writeStealthNotFound(w)
	}
}

func (s *Server) handleKV(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/kv/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || !isValidIdentifier(parts[0]) || !isValidIdentifier(parts[1]) {
		writeStealthNotFound(w)
		return
	}
	ns, key := parts[0], parts[1]

	switch r.Method {
	case http.MethodGet:
		data, meta, err := s.kv.GetIfModified(ns, key, r.Header.Get("If-None-Match"))
		if errors.Is(err, errNotFound) {
			w.Header().Set("X-Error", "not_found")
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not_found"})
			return
		}
		if errors.Is(err, errNotModified) {
			setKVMetaHeaders(w, meta)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if err != nil {
			s.logger.Printf("kv get %s/%s error: %v", ns, key, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		setKVMetaHeaders(w, meta)
		w.Header().Set("Content-Type", meta.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)

	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload_too_large"})
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read_body_failed"})
			}
			return
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/json; charset=utf-8"
		}
		meta, conflictData, conflictMeta, err := s.kv.Put(ns, key, body, PutOptions{
			IfMatch:      r.Header.Get("If-Match"),
			IfNoneMatch:  r.Header.Get("If-None-Match"),
			ContentType:  ct,
			MaxSnapshots: s.cfg.MaxSnapshots,
		})
		if errors.Is(err, errPreconditionFailed) {
			if conflictMeta != nil {
				w.Header().Set("X-Error", "precondition_failed")
				setKVMetaHeaders(w, conflictMeta)
				w.Header().Set("Content-Type", conflictMeta.ContentType)
				w.Header().Set("Content-Length", strconv.Itoa(len(conflictData)))
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write(conflictData)
				return
			}
			w.Header().Set("X-Error", "not_found")
			writeJSON(w, http.StatusPreconditionFailed, map[string]any{"ok": false, "error": "not_found"})
			return
		}
		if err != nil {
			s.logger.Printf("kv put %s/%s error: %v", ns, key, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		setKVMetaHeaders(w, meta)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"namespace":  meta.Namespace,
			"key":        meta.Key,
			"revision":   meta.Revision,
			"etag":       meta.ETag,
			"size":       meta.Size,
			"updated_at": meta.UpdatedAt,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func setKVMetaHeaders(w http.ResponseWriter, meta *KVMeta) {
	w.Header().Set("ETag", meta.ETag)
	w.Header().Set("X-Revision", strconv.FormatUint(meta.Revision, 10))
	w.Header().Set("X-Updated-At", strconv.FormatInt(meta.UpdatedAt, 10))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeStealthNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "init-tls":
		err = runInitTLS(os.Args[2:])
	case "gen-token":
		err = runGenToken(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "app-state-syncd %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `app-state-syncd %s — lightweight HTTPS state synchronization daemon

Usage:
  app-state-syncd serve --config <path>
  app-state-syncd init-tls --cert <path> --key <path> [--hosts 127.0.0.1] [--days 3650]
  app-state-syncd gen-token [--bytes 32]
  app-state-syncd version
`, version)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/app-state-syncd/config.json", "path to JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("ensure data_dir: %w", err)
	}
	fp, err := fingerprintFile(cfg.TLS.CertFile)
	if err != nil {
		return fmt.Errorf("read cert fingerprint: %w", err)
	}

	logger := log.New(os.Stdout, "[app-state-syncd] ", log.LstdFlags|log.LUTC)
	httpSrv := &http.Server{
		Addr:    cfg.Listen,
		Handler: newServer(cfg, logger),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ErrorLog:          log.New(os.Stderr, "[app-state-syncd/tls] ", log.LstdFlags|log.LUTC),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening https://%s (tokens=%d cert_sha256=%s)", cfg.Listen, len(cfg.Tokens), fp)
		if err := httpSrv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Printf("received %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(ctx)
	}
}

func runInitTLS(args []string) error {
	fs := flag.NewFlagSet("init-tls", flag.ContinueOnError)
	certPath := fs.String("cert", "", "output certificate PEM path")
	keyPath := fs.String("key", "", "output private key PEM path")
	hostsRaw := fs.String("hosts", "127.0.0.1", "comma-separated IP addresses or DNS names for SAN")
	days := fs.Int("days", 3650, "certificate validity in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*certPath) == "" || strings.TrimSpace(*keyPath) == "" {
		return errors.New("--cert and --key are required")
	}
	fp, err := generateSelfSignedCert(*certPath, *keyPath, strings.Split(*hostsRaw, ","), *days)
	if err != nil {
		return err
	}
	fmt.Printf("cert=%s\nkey=%s\nsha256=%s\n", *certPath, *keyPath, fp)
	return nil
}

func runGenToken(args []string) error {
	fs := flag.NewFlagSet("gen-token", flag.ContinueOnError)
	numBytes := fs.Int("bytes", 32, "number of random bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *numBytes < 16 || *numBytes > 128 {
		return errors.New("--bytes must be between 16 and 128")
	}
	buf := make([]byte, *numBytes)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(buf))
	return nil
}
