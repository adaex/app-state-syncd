package auth

import (
	"crypto/subtle"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxTrackedIPs = 4096

// MatchBearer extracts a Bearer token from the Authorization header and checks it
// against allowed tokens using constant-time comparison.
func MatchBearer(r *http.Request, allowed []string) bool {
	tok := ExtractBearer(r)
	if tok == "" {
		return false
	}
	return MatchToken(tok, allowed)
}

func ExtractBearer(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) <= 7 {
		return ""
	}
	if !strings.EqualFold(hdr[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(hdr[7:])
}

func MatchToken(candidate string, allowed []string) bool {
	if candidate == "" || len(allowed) == 0 {
		return false
	}
	candBytes := []byte(candidate)
	matched := 0
	for _, tok := range allowed {
		if subtle.ConstantTimeCompare(candBytes, []byte(tok)) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

type failBucket struct {
	count   int
	resetAt time.Time
}

// FailLimiter tracks failed authentication attempts per client IP with bounded memory.
type FailLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string]*failBucket
}

func NewFailLimiter(limit int, window time.Duration) *FailLimiter {
	if limit <= 0 {
		limit = 30
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &FailLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string]*failBucket),
	}
}

func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (l *FailLimiter) IsBlocked(ip string) bool {
	if l == nil || ip == "" {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		return false
	}
	if now.After(b.resetAt) {
		delete(l.buckets, ip)
		return false
	}
	return b.count >= l.limit
}

func (l *FailLimiter) Update(limit int, window time.Duration) {
	if l == nil {
		return
	}
	if limit <= 0 {
		limit = 30
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	l.mu.Lock()
	l.limit = limit
	l.window = window
	l.mu.Unlock()
}

func (l *FailLimiter) RecordFailure(ip string) {
	if l == nil || ip == "" {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if _, exists := l.buckets[ip]; !exists && len(l.buckets) >= maxTrackedIPs {
		for k, b := range l.buckets {
			if now.After(b.resetAt) {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= maxTrackedIPs {
			l.evictLowestPriorityLocked(maxTrackedIPs / 8)
		}
	}

	b, ok := l.buckets[ip]
	if !ok || now.After(b.resetAt) {
		l.buckets[ip] = &failBucket{
			count:   1,
			resetAt: now.Add(l.window),
		}
		return
	}
	b.count++
}

// evictLowestPriorityLocked drops up to n entries, preferring non-blocked IPs
// with the smallest failure count and earliest expiry so active bans survive IP spray.
func (l *FailLimiter) evictLowestPriorityLocked(n int) {
	if n <= 0 || len(l.buckets) == 0 {
		return
	}
	type candidate struct {
		ip      string
		blocked bool
		count   int
		resetAt time.Time
	}
	cands := make([]candidate, 0, len(l.buckets))
	for k, b := range l.buckets {
		cands = append(cands, candidate{
			ip:      k,
			blocked: b.count >= l.limit,
			count:   b.count,
			resetAt: b.resetAt,
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].blocked != cands[j].blocked {
			return !cands[i].blocked
		}
		if cands[i].count != cands[j].count {
			return cands[i].count < cands[j].count
		}
		return cands[i].resetAt.Before(cands[j].resetAt)
	})
	if n > len(cands) {
		n = len(cands)
	}
	for i := 0; i < n; i++ {
		delete(l.buckets, cands[i].ip)
	}
}
