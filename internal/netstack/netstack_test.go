package netstack_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/netstack"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
)

func startNode(t *testing.T, opts ygg.Options) *ygg.Node {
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

func yggAddr(t *testing.T, n *ygg.Node) netip.Addr {
	t.Helper()
	a, ok := netip.AddrFromSlice(n.Address())
	if !ok {
		t.Fatalf("bad ygg address %v", n.Address())
	}
	return a
}

// TestUDPOverYgg verifies the underlay carries UDP between two nodes'
// Yggdrasil addresses, exercising the ipv6rwc bridge end to end.
func TestUDPOverYgg(t *testing.T) {
	a := startNode(t, ygg.Options{})
	laddr, err := a.Listen("tls://127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	b := startNode(t, ygg.Options{Peers: []string{"tls://" + laddr}})

	if !waitForPeer(a, b, 15*time.Second) {
		t.Fatal("nodes did not peer")
	}

	aAddr, bAddr := yggAddr(t, a), yggAddr(t, b)

	ua, err := netstack.New(a.IPv6RWC(), aAddr, int(a.MTU()))
	if err != nil {
		t.Fatalf("underlay a: %v", err)
	}
	defer ua.Close()
	ub, err := netstack.New(b.IPv6RWC(), bAddr, int(b.MTU()))
	if err != nil {
		t.Fatalf("underlay b: %v", err)
	}
	defer ub.Close()

	const port = 9999
	listener, err := ua.Net().ListenUDPAddrPort(netip.AddrPortFrom(aAddr, port))
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer listener.Close()

	sender, err := ub.Net().ListenUDPAddrPort(netip.AddrPortFrom(bAddr, 0))
	if err != nil {
		t.Fatalf("sender udp: %v", err)
	}
	defer sender.Close()

	const msg = "hello ygg"
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 1500)
		n, _, err := listener.ReadFrom(buf)
		if err == nil {
			got <- string(buf[:n])
		}
	}()

	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(aAddr, port))
	// The first datagrams can drop while the Yggdrasil session establishes, so
	// resend until one arrives.
	deadline := time.After(15 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case s := <-got:
			if s != msg {
				t.Fatalf("got %q, want %q", s, msg)
			}
			return
		case <-deadline:
			t.Fatal("no UDP datagram received over Yggdrasil")
		case <-tick.C:
			if _, err := sender.WriteTo([]byte(msg), dst); err != nil {
				t.Fatalf("send: %v", err)
			}
		}
	}
}

func waitForPeer(a, b *ygg.Node, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if a.PeerCount() > 0 && b.PeerCount() > 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}
