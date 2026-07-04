package peer

import (
	"sync"
	"time"
)

// failedCandidateTTL bounds how long a local candidate IP stays excluded after
// its WireGuard handshake failed. It must outlast a single ICE retry cycle so a
// wedged candidate (for example an unroutable ULA chosen as the source address)
// is not retried immediately, yet it lets a false positive self-heal — notably
// an IP denylisted because the remote peer roamed rather than because the local
// address was at fault.
const failedCandidateTTL = 5 * time.Minute

// failedCandidateResetThreshold is the number of consecutive WireGuard
// handshake failures after which the denylist is discarded so ICE re-evaluates
// every local candidate from scratch.
//
// Without it, a peer-side outage (for example an iOS tunnel suspended on roam)
// can poison the denylist with healthy local IPs that kept failing only because
// the peer was unreachable. Each failure refreshes the entry's timestamp, so
// the TTL never drains and the agent stays stuck on relay until a daemon
// restart. Resetting is the in-process equivalent of that restart.
const failedCandidateResetThreshold = 3

// failedCandidateDenylist tracks local ICE candidate IPs whose WireGuard
// handshake failed, so the next ICE negotiation can exclude them. It is safe
// for concurrent use.
type failedCandidateDenylist struct {
	mu                  sync.Mutex
	ips                 map[string]time.Time
	ttl                 time.Duration
	consecutiveFailures int
	resetThreshold      int
}

func newFailedCandidateDenylist() *failedCandidateDenylist {
	return &failedCandidateDenylist{
		ips:            make(map[string]time.Time),
		ttl:            failedCandidateTTL,
		resetThreshold: failedCandidateResetThreshold,
	}
}

// registerFailure records that the WireGuard handshake on a local candidate
// failed. It adds ip to the denylist, unless the consecutive-failure threshold
// has been reached, in which case it clears the denylist and reports the reset
// so the caller can log it and let ICE re-evaluate all candidates.
func (d *failedCandidateDenylist) registerFailure(ip string) (reset bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.consecutiveFailures++
	if d.consecutiveFailures >= d.resetThreshold {
		clear(d.ips)
		d.consecutiveFailures = 0
		return true
	}

	d.ips[ip] = time.Now()
	return false
}

// registerSuccess clears the denylist and resets the failure streak, since a
// successful handshake means any pending exclusion is stale.
func (d *failedCandidateDenylist) registerSuccess() {
	d.mu.Lock()
	defer d.mu.Unlock()

	clear(d.ips)
	d.consecutiveFailures = 0
}

// list returns the currently active (non-expired) failed IPs and drops expired
// entries as a side effect. The returned slice is safe to hand to the ICE layer
// without holding the lock.
func (d *failedCandidateDenylist) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	active := make([]string, 0, len(d.ips))
	for ip, stamped := range d.ips {
		if now.Sub(stamped) > d.ttl {
			delete(d.ips, ip)
			continue
		}
		active = append(active, ip)
	}
	return active
}
