package auth

import (
	"crypto/subtle"
	"net"
	"net/http"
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
	if len(hdr) <= 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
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

	if b, ok := l.buckets[ip]; ok {
		if now.After(b.resetAt) {
			b.count = 1
			b.resetAt = now.Add(l.window)
		} else {
			b.count++
		}
		return
	}

	if len(l.buckets) >= maxTrackedIPs {
		for k, b := range l.buckets {
			if now.After(b.resetAt) {
				delete(l.buckets, k)
			}
		}
		// Still full: evict non-blocked entries first so active bans survive IP sprays.
		if len(l.buckets) >= maxTrackedIPs {
			for k, b := range l.buckets {
				if b.count < l.limit {
					delete(l.buckets, k)
					if len(l.buckets) < maxTrackedIPs/2 {
						break
					}
				}
			}
		}
		if len(l.buckets) >= maxTrackedIPs {
			return
		}
	}

	l.buckets[ip] = &failBucket{
		count:   1,
		resetAt: now.Add(l.window),
	}
}
