package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestFailedCandidateDenylist_AddListClear(t *testing.T) {
	d := newFailedCandidateDenylist()
	assert.Empty(t, d.list(), "fresh denylist lists nothing")

	d.add("fdfb:66d2:c361:10::1")
	d.add("2605:59c8:22e3:3e10::1")

	assert.ElementsMatch(t,
		[]string{"fdfb:66d2:c361:10::1", "2605:59c8:22e3:3e10::1"},
		d.list(), "listed IPs must match the added ones")

	d.clear()
	assert.Empty(t, d.list(), "cleared denylist lists nothing")
}

func TestFailedCandidateDenylist_TTLExpiry(t *testing.T) {
	d := newFailedCandidateDenylist()
	d.ttl = 20 * time.Millisecond // ponytail: shrink TTL so the test runs fast

	d.add("fdfb:66d2:c361:10::1")
	assert.Contains(t, d.list(), "fdfb:66d2:c361:10::1")

	time.Sleep(25 * time.Millisecond)
	assert.Empty(t, d.list(), "expired entries must be swept and not listed")
}
