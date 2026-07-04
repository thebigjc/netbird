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

// failedCandidateDenylist tracks local ICE candidate IPs whose WireGuard
// handshake failed, so the next ICE negotiation can exclude them. It is safe
// for concurrent use.
type failedCandidateDenylist struct {
	mu  sync.Mutex
	ips map[string]time.Time
	ttl time.Duration
}

func newFailedCandidateDenylist() *failedCandidateDenylist {
	return &failedCandidateDenylist{
		ips: make(map[string]time.Time),
		ttl: failedCandidateTTL,
	}
}

// add records ip as a failed local candidate, stamped at the current time.
func (d *failedCandidateDenylist) add(ip string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ips[ip] = time.Now()
}

// clear removes every entry. A successful WireGuard handshake implies any
// pending exclusion is stale.
func (d *failedCandidateDenylist) clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.ips)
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
