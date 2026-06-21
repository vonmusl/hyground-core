package client_test

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/client"
	"codeberg.org/vonmusl/hyground-core/internal/dataplane"
	"codeberg.org/vonmusl/hyground-core/internal/wg"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

func loadID(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestClientConnectsAndRoutes drives the client orchestration end to end: the
// client brings up Yggdrasil + the tunnel via client.Connect and reaches a TCP
// service on the server's inner address.
func TestClientConnectsAndRoutes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping data-plane integration test in -short mode")
	}

	const (
		serverInner = "10.10.0.1"
		clientInner = "10.10.0.2"
		serverPort  = 51820
		clientPort  = 51821
	)

	// --- server side (built directly; it only responds) ---
	serverID := loadID(t)
	serverNode, err := ygg.New(ygg.Options{Cert: serverID.TLSCertificate()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverNode.Stop)
	laddr, err := serverNode.Listen("tls://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	serverTunDev, serverTnet, err := wgnetstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(serverInner)}, nil, wg.InnerMTU)
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, _ := wg.GenerateKeypair()
	clientKeys, _ := wg.GenerateKeypair()

	serverTunnel, err := dataplane.Start(serverNode, dataplane.Config{
		InnerTun:   serverTunDev,
		ListenPort: serverPort,
		PrivateKey: serverKeys.Private,
		Peer: dataplane.Peer{
			PublicKey:  clientKeys.Public,
			AllowedIPs: []string{clientInner + "/32"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverTunnel.Stop)

	// TCP echo on the server's inner address.
	const want = "reach the high ground"
	ln, err := serverTnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(serverInner), 80))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn)
	}()

	// --- client side (via the client package) ---
	clientID := loadID(t)
	clientTunDev, clientTnet, err := wgnetstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(clientInner)}, nil, wg.InnerMTU)
	if err != nil {
		t.Fatal(err)
	}

	c, err := client.Connect(client.Config{
		Cert:              clientID.TLSCertificate(),
		Peers:             []string{"tls://" + laddr},
		InnerTun:          clientTunDev,
		ListenPort:        clientPort,
		WGPrivateKey:      clientKeys.Private,
		ServerWGPublicKey: serverKeys.Public,
		ServerWGEndpoint:  fmt.Sprintf("[%s]:%d", serverNode.Address().String(), serverPort),
		AllowedIPs:        []string{serverInner + "/32"},
	})
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(c.Stop)

	// Dial the server's inner service through the tunnel.
	dst := netip.AddrPortFrom(netip.MustParseAddr(serverInner), 80)
	overall := time.Now().Add(30 * time.Second)
	for {
		if time.Now().After(overall) {
			t.Fatal("client could not reach the server through the tunnel")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := clientTnet.DialContextTCPAddrPort(ctx, dst)
		cancel()
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(want)); err != nil {
			conn.Close()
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
		return
	}
}
