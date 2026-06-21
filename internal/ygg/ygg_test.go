package ygg_test

import (
	"testing"
	"time"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
)

func newNode(t *testing.T, opts ygg.Options) *ygg.Node {
	t.Helper()
	id, err := identity.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts.Cert = id.TLSCertificate()
	n, err := ygg.New(opts)
	if err != nil {
		t.Fatalf("ygg.New: %v", err)
	}
	t.Cleanup(n.Stop)
	return n
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// isYgg reports whether ip is in the Yggdrasil 0200::/7 range.
func isYgg(ip []byte) bool {
	return len(ip) == 16 && ip[0]&0xfe == 0x02
}

func TestTwoNodesPeer(t *testing.T) {
	a := newNode(t, ygg.Options{})
	laddr, err := a.Listen("tls://127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := newNode(t, ygg.Options{Peers: []string{"tls://" + laddr}})

	if !isYgg(a.Address()) {
		t.Errorf("node A address %v is not a Yggdrasil address", a.Address())
	}
	if !isYgg(b.Address()) {
		t.Errorf("node B address %v is not a Yggdrasil address", b.Address())
	}
	if a.Address().Equal(b.Address()) {
		t.Error("distinct nodes share an address")
	}

	if !waitFor(t, 15*time.Second, func() bool {
		return a.PeerCount() > 0 && b.PeerCount() > 0
	}) {
		t.Fatalf("nodes did not peer: A peers=%d B peers=%d", a.PeerCount(), b.PeerCount())
	}
}
