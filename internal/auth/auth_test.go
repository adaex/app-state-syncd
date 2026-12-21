package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestFailLimiterRetainsBlockedIPUnderIPSprayAndUpdate(t *testing.T) {
	limiter := NewFailLimiter(3, 5*time.Minute)
	attacker := "198.51.100.9"
	for i := 0; i < 3; i++ {
		limiter.RecordFailure(attacker)
	}
	if !limiter.IsBlocked(attacker) {
		t.Fatalf("expected %s to be blocked", attacker)
	}

	// Spray more unique IPs than maxTrackedIPs with 1 failure each
	for i := 0; i < maxTrackedIPs+500; i++ {
		limiter.RecordFailure(fmt.Sprintf("203.0.%d.%d", i/256, i%256))
	}

	if !limiter.IsBlocked(attacker) {
		t.Fatalf("expected active ban on %s to survive IP spray", attacker)
	}

	// Reloading config updates thresholds without clearing active bans
	limiter.Update(3, 10*time.Minute)
	if !limiter.IsBlocked(attacker) {
		t.Fatalf("expected active ban on %s to survive limiter Update", attacker)
	}
}
