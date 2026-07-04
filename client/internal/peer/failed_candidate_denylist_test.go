package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestFailedCandidateDenylist_FailureAndSuccess(t *testing.T) {
	d := newFailedCandidateDenylist()
	d.resetThreshold = 3

	assert.False(t, d.registerFailure("fdfb:66d2:c361:10::1"))
	assert.False(t, d.registerFailure("2605:59c8:22e3:3e10::1"))
	assert.ElementsMatch(t,
		[]string{"fdfb:66d2:c361:10::1", "2605:59c8:22e3:3e10::1"},
		d.list(), "non-resetting failures must populate the denylist")

	d.registerSuccess()
	assert.Empty(t, d.list(), "success must clear the denylist")
}

func TestFailedCandidateDenylist_ResetsAfterConsecutiveFailures(t *testing.T) {
	d := newFailedCandidateDenylist()
	d.resetThreshold = 3

	// Two consecutive failures populate the denylist without resetting.
	assert.False(t, d.registerFailure("fdfb:66d2:c361:10::1"))
	assert.False(t, d.registerFailure("2605:59c8:22e3:3e10::1"))
	assert.Len(t, d.list(), 2)

	// A third consecutive failure exceeds the threshold: denylist resets so ICE
	// re-evaluates every local candidate, and the streak starts over.
	assert.True(t, d.registerFailure("169.254.91.22"), "threshold failure must report a reset")
	assert.Empty(t, d.list(), "denylist must be cleared after a threshold reset")

	// A success afterwards keeps it clean and the streak reset.
	assert.False(t, d.registerFailure("fdfb:66d2:c361:10::1"))
	d.registerSuccess()
	assert.Empty(t, d.list())
}

func TestFailedCandidateDenylist_TTLExpiry(t *testing.T) {
	d := newFailedCandidateDenylist()
	d.ttl = 20 * time.Millisecond // ponytail: shrink TTL so the test runs fast

	assert.False(t, d.registerFailure("fdfb:66d2:c361:10::1"))
	assert.Contains(t, d.list(), "fdfb:66d2:c361:10::1")

	time.Sleep(25 * time.Millisecond)
	assert.Empty(t, d.list(), "expired entries must be swept and not listed")
}
