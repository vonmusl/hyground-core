package dataplane_test

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/dataplane"
	"codeberg.org/vonmusl/hyground-core/internal/wg"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

func node(t *testing.T, opts ygg.Options) *ygg.Node {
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

// TestTrafficWGOverYgg brings up two cores, chains WireGuard over Yggdrasil
// between them, and passes a TCP request/response through the inner tunnel.
// This is the Pass-2 definition of done.
func TestTrafficWGOverYgg(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping data-plane integration test in -short mode")
	}

	// Two peered Yggdrasil nodes.
	a := node(t, ygg.Options{})
	laddr, err := a.Listen("tls://127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	b := node(t, ygg.Options{Peers: []string{"tls://" + laddr}})

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && (a.PeerCount() == 0 || b.PeerCount() == 0) {
		time.Sleep(50 * time.Millisecond)
	}
	if a.PeerCount() == 0 || b.PeerCount() == 0 {
		t.Fatal("nodes did not peer")
	}

	// Inner WireGuard interfaces (userspace netstack tuns).
	const (
		aInner = "10.10.0.1"
		bInner = "10.10.0.2"
		aPort  = 51820
		bPort  = 51821
	)
	aTunDev, aTnet, err := wgnetstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(aInner)}, nil, wg.InnerMTU)
	if err != nil {
		t.Fatalf("inner tun a: %v", err)
	}
	bTunDev, bTnet, err := wgnetstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(bInner)}, nil, wg.InnerMTU)
	if err != nil {
		t.Fatalf("inner tun b: %v", err)
	}

	aKeys, _ := wg.GenerateKeypair()
	bKeys, _ := wg.GenerateKeypair()

	endpoint := func(n *ygg.Node, port int) string {
		return fmt.Sprintf("[%s]:%d", n.Address().String(), port)
	}

	aTun, err := dataplane.Start(a, dataplane.Config{
		InnerTun:   aTunDev,
		ListenPort: aPort,
		PrivateKey: aKeys.Private,
		Peer: dataplane.Peer{
			// A is the server: no endpoint, no keepalive. It only responds.
			PublicKey:  bKeys.Public,
			AllowedIPs: []string{bInner + "/32"},
		},
	})
	if err != nil {
		t.Fatalf("start tunnel a: %v", err)
	}
	defer aTun.Stop()

	bTun, err := dataplane.Start(b, dataplane.Config{
		InnerTun:   bTunDev,
		ListenPort: bPort,
		PrivateKey: bKeys.Private,
		Peer: dataplane.Peer{
			PublicKey:        aKeys.Public,
			Endpoint:         endpoint(a, aPort),
			AllowedIPs:       []string{aInner + "/32"},
			KeepaliveSeconds: 5,
		},
	})
	if err != nil {
		t.Fatalf("start tunnel b: %v", err)
	}
	defer bTun.Stop()

	// TCP echo server on A's inner address.
	const want = "hyground over the high ground"
	ln, err := aTnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(aInner), 80))
	if err != nil {
		t.Fatalf("inner listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn) // echo
	}()

	// Dial from B through the tunnel, retrying while the handshake + ygg session
	// establish.
	dst := netip.AddrPortFrom(netip.MustParseAddr(aInner), 80)
	overall := time.Now().Add(30 * time.Second)
	for {
		if time.Now().After(overall) {
			t.Fatal("could not establish inner TCP connection over the tunnel")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := bTnet.DialContextTCPAddrPort(ctx, dst)
		cancel()
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}

		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(want)); err != nil {
			conn.Close()
			time.Sleep(500 * time.Millisecond)
			continue
		}
		buf := make([]byte, len(want))
		_, err = io.ReadFull(conn, buf)
		conn.Close()
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if string(buf) != want {
			t.Fatalf("echo = %q, want %q", buf, want)
		}
		return // success: traffic passed WG-over-ygg
	}
}
