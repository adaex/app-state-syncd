package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adaex/app-state-syncd/internal/auth"
	"github.com/adaex/app-state-syncd/internal/config"
	"github.com/adaex/app-state-syncd/internal/storage"
)

type Server struct {
	mu      sync.RWMutex
	cfg     *config.Config
	kv      *storage.KVStore
	logs    *storage.LogStore
	limiter *auth.FailLimiter
	proxies map[string]*compiledProxy
	logger  *log.Logger
}

type compiledProxy struct {
	cfg     config.ProxyConfig
	handler *httputil.ReverseProxy
}

func New(cfg *config.Config, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	s := &Server{
		kv:     storage.NewKVStore(cfg.DataDir),
		logs:   storage.NewLogStore(cfg.DataDir),
		logger: logger,
	}
	s.applyConfigLocked(cfg)
	return s
}

func (s *Server) Reload(cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil || s.cfg.DataDir != cfg.DataDir {
		s.kv = storage.NewKVStore(cfg.DataDir)
		s.logs = storage.NewLogStore(cfg.DataDir)
	}
	s.applyConfigLocked(cfg)
}

func (s *Server) applyConfigLocked(cfg *config.Config) {
	s.cfg = cfg
	window := time.Duration(cfg.AuthFailWindowS) * time.Second
	if s.limiter == nil {
		s.limiter = auth.NewFailLimiter(cfg.AuthFailLimit, window)
	} else {
		s.limiter.Update(cfg.AuthFailLimit, window)
	}
	compiled := make(map[string]*compiledProxy, len(cfg.Proxies))
	for name, pcfg := range cfg.Proxies {
		target, err := url.Parse(pcfg.Upstream)
		if err != nil {
			continue
		}
		prefix := "/proxy/" + name
		strip := pcfg.ShouldStripPrefix()
		passTok := pcfg.PassThroughToken
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				if !passTok {
					pr.Out.Header.Del("Authorization")
				}
				if strip {
					stripURLPrefix(pr.Out.URL, prefix)
				}
				pr.SetURL(target)
				pr.SetXForwarded()
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				s.logger.Printf("proxy %s upstream error: %v", name, err)
				setAPIHeaders(w)
				writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "upstream_unavailable"})
			},
		}
		compiled[name] = &compiledProxy{cfg: pcfg, handler: rp}
	}
	s.proxies = compiled
}

func (s *Server) snapshot() (*config.Config, *storage.KVStore, *storage.LogStore, *auth.FailLimiter, map[string]*compiledProxy) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg, s.kv, s.logs, s.limiter, s.proxies
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg, kv, logs, limiter, proxies := s.snapshot()
	ip := auth.ClientIP(r)
	if limiter.IsBlocked(ip) {
		writeStealthNotFound(w)
		return
	}

	path := r.URL.Path

	switch {
	case path == "/v1/health":
		setAPIHeaders(w)
		s.handleHealth(w, r, cfg, limiter, ip)
		return
	case strings.HasPrefix(path, "/v1/kv/"):
		setAPIHeaders(w)
		s.handleKV(w, r, cfg, kv, limiter, ip)
		return
	case strings.HasPrefix(path, "/v1/log/"):
		setAPIHeaders(w)
		s.handleLog(w, r, cfg, logs, limiter, ip)
		return
	case strings.HasPrefix(path, "/proxy/"):
		s.handleProxy(w, r, proxies, limiter, ip)
		return
	default:
		if auth.ExtractBearer(r) != "" {
			limiter.RecordFailure(ip)
		}
		writeStealthNotFound(w)
		return
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, cfg *config.Config, limiter *auth.FailLimiter, ip string) {
	tok := auth.ExtractBearer(r)
	if tok == "" || !matchesAnyToken(tok, cfg) {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func matchesAnyToken(tok string, cfg *config.Config) bool {
	for _, ns := range cfg.Namespaces {
		if auth.MatchToken(tok, ns.Tokens) {
			return true
		}
	}
	for _, p := range cfg.Proxies {
		if auth.MatchToken(tok, p.Tokens) {
			return true
		}
	}
	return false
}

func (s *Server) handleKV(w http.ResponseWriter, r *http.Request, cfg *config.Config, kv *storage.KVStore, limiter *auth.FailLimiter, ip string) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/kv/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) < 1 || len(parts) > 2 {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	nsName := parts[0]
	nsCfg, ok := cfg.Namespaces[nsName]
	if !ok || !auth.MatchBearer(r, nsCfg.Tokens) {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	if !nsCfg.KVEnabled() {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "kv_disabled"})
		return
	}

	// List keys in namespace: GET /v1/kv/{ns}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		items, err := kv.List(nsName)
		if err != nil {
			s.logger.Printf("kv list %s error: %v", nsName, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "namespace": nsName, "items": items})
		return
	}

	key := parts[1]
	if !config.IsValidIdentifier(key) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_key"})
		return
	}

	switch r.Method {
	case http.MethodHead, http.MethodGet:
		isHead := r.Method == http.MethodHead
		var (
			data []byte
			meta *storage.KVMeta
			err  error
		)
		if isHead {
			meta, err = kv.Head(nsName, key)
		} else {
			data, meta, err = kv.GetIfModified(nsName, key, r.Header.Get("If-None-Match"))
		}
		if errors.Is(err, storage.ErrNotFound) {
			w.Header().Set("X-Error", "not_found")
			if isHead {
				w.WriteHeader(http.StatusNotFound)
			} else {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not_found"})
			}
			return
		}
		if errors.Is(err, storage.ErrNotModified) {
			setKVMetaHeaders(w, meta)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if err != nil {
			s.logger.Printf("kv %s %s/%s error: %v", r.Method, nsName, key, err)
			if isHead {
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			}
			return
		}
		setKVMetaHeaders(w, meta)
		if isHead {
			if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" && storage.MatchesCondition(inm, meta) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", meta.ContentType)
			w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", meta.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)

	case http.MethodPut:
		body, ok := readBoundedBody(w, r, nsCfg.MaxBodyBytes)
		if !ok {
			return
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/json; charset=utf-8"
		}
		meta, conflictData, conflictMeta, err := kv.Put(nsName, key, body, storage.PutOptions{
			IfMatch:      r.Header.Get("If-Match"),
			IfNoneMatch:  r.Header.Get("If-None-Match"),
			ContentType:  ct,
			MaxSnapshots: nsCfg.MaxSnapshots,
		})
		if errors.Is(err, storage.ErrPreconditionFailed) {
			writeConflictResponse(w, conflictData, conflictMeta)
			return
		}
		if err != nil {
			s.logger.Printf("kv put %s/%s error: %v", nsName, key, err)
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

	case http.MethodDelete:
		meta, conflictData, conflictMeta, err := kv.Delete(nsName, key, r.Header.Get("If-Match"), nsCfg.MaxSnapshots)
		if errors.Is(err, storage.ErrNotFound) {
			w.Header().Set("X-Error", "not_found")
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not_found"})
			return
		}
		if errors.Is(err, storage.ErrPreconditionFailed) {
			writeConflictResponse(w, conflictData, conflictMeta)
			return
		}
		if err != nil {
			s.logger.Printf("kv delete %s/%s error: %v", nsName, key, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"deleted":    true,
			"revision":   meta.Revision,
			"updated_at": meta.UpdatedAt,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request, cfg *config.Config, logs *storage.LogStore, limiter *auth.FailLimiter, ip string) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/log/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	nsName, stream := parts[0], parts[1]
	nsCfg, ok := cfg.Namespaces[nsName]
	if !ok || !auth.MatchBearer(r, nsCfg.Tokens) {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	if !nsCfg.LogEnabled() {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "log_disabled"})
		return
	}
	if !config.IsValidIdentifier(stream) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_stream"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		var since uint64
		if rawSince := strings.TrimSpace(r.URL.Query().Get("since")); rawSince != "" {
			v, err := strconv.ParseUint(rawSince, 10, 64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_since"})
				return
			}
			since = v
		}
		limit := 200
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			v, err := strconv.Atoi(rawLimit)
			if err != nil || v <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_limit"})
				return
			}
			limit = v
		}
		res, err := logs.ReadSince(nsName, stream, since, limit)
		if err != nil {
			s.logger.Printf("log read %s/%s error: %v", nsName, stream, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"events":   res.Events,
			"last_seq": res.LastSeq,
			"has_more": res.HasMore,
		})

	case http.MethodPost:
		body, ok := readBoundedBody(w, r, nsCfg.MaxBodyBytes)
		if !ok {
			return
		}
		payloads, err := parseLogAppendPayload(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		firstSeq, lastSeq, err := logs.Append(nsName, stream, payloads, nsCfg.MaxLogEvents)
		if err != nil {
			s.logger.Printf("log append %s/%s error: %v", nsName, stream, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "storage_error"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"first_seq": firstSeq,
			"last_seq":  lastSeq,
			"appended":  len(payloads),
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request, proxies map[string]*compiledProxy, limiter *auth.FailLimiter, ip string) {
	rest := strings.TrimPrefix(r.URL.Path, "/proxy/")
	slash := strings.IndexByte(rest, '/')
	name := rest
	if slash >= 0 {
		name = rest[:slash]
	}
	cp, ok := proxies[name]
	if !ok || !auth.MatchBearer(r, cp.cfg.Tokens) {
		limiter.RecordFailure(ip)
		writeStealthNotFound(w)
		return
	}
	cp.handler.ServeHTTP(w, r)
}

func stripURLPrefix(u *url.URL, prefix string) {
	trimmed := strings.TrimPrefix(u.Path, prefix)
	if trimmed == "" {
		trimmed = "/"
	}
	u.Path = trimmed
	if u.RawPath == "" {
		return
	}
	if !strings.HasPrefix(u.RawPath, prefix) {
		u.RawPath = ""
		return
	}
	rt := strings.TrimPrefix(u.RawPath, prefix)
	if rt == "" {
		rt = "/"
	}
	u.RawPath = rt
}

func parseLogAppendPayload(body []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("invalid_json")
	}
	// Treat {"events": [...]} as a batch envelope only when "events" is the sole top-level key.
	if trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return nil, errors.New("invalid_json")
		}
		if len(rawMap) == 1 {
			if evRaw, ok := rawMap["events"]; ok {
				var list []json.RawMessage
				if err := json.Unmarshal(evRaw, &list); err == nil {
					if len(list) == 0 {
						return nil, errors.New("empty_events")
					}
					return list, nil
				}
			}
		}
		return []json.RawMessage{trimmed}, nil
	}
	if !json.Valid(trimmed) {
		return nil, errors.New("invalid_json")
	}
	return []json.RawMessage{trimmed}, nil
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err == nil {
		return body, true
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload_too_large"})
		return nil, false
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read_body_failed"})
	return nil, false
}

func setAPIHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func setKVMetaHeaders(w http.ResponseWriter, meta *storage.KVMeta) {
	w.Header().Set("ETag", meta.ETag)
	w.Header().Set("X-Revision", strconv.FormatUint(meta.Revision, 10))
	w.Header().Set("X-Updated-At", strconv.FormatInt(meta.UpdatedAt, 10))
}

func writeConflictResponse(w http.ResponseWriter, conflictData []byte, conflictMeta *storage.KVMeta) {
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
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeStealthNotFound(w http.ResponseWriter) {
	setAPIHeaders(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}
