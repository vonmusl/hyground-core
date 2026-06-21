// Package netstack runs a userspace IPv6 network stack over a Yggdrasil L3
// stream.
//
// Yggdrasil gives us raw IPv6 packets via ipv6rwc (no OS tun). To send UDP to a
// peer's Yggdrasil address — which is what WireGuard needs as its endpoint — we
// need an IP+UDP stack bound to our own Yggdrasil address. We reuse the gVisor
// stack that ships with wireguard-go (tun/netstack): CreateNetTUN yields a
// tun.Device plus a *netstack.Net offering ListenUDP/DialUDP. We bridge the
// tun.Device to the Yggdrasil ipv6rwc stream with two pumps:
//
//	netstack wants to send  -> tun.Read  -> ipv6rwc.Write -> Yggdrasil
//	Yggdrasil delivers      -> ipv6rwc.Read -> tun.Write  -> netstack
//
// The resulting *Net is the userspace UDP socket source for WireGuard's custom
// conn.Bind (see package wg).
package netstack

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"golang.zx2c4.com/wireguard/tun"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

// maxPacket bounds the per-read buffer; Yggdrasil's overlay MTU is large, but
// the UDP datagrams we carry (WireGuard over IPv6) are well under this.
const maxPacket = 65535

// Underlay is a userspace IPv6 stack bound to a Yggdrasil address, bridged to
// that node's ipv6rwc stream.
type Underlay struct {
	tun    tun.Device
	net    *wgnetstack.Net
	rwc    *ipv6rwc.ReadWriteCloser
	closed atomic.Bool
}

// New builds the underlay stack bound to addr (the node's Yggdrasil IPv6) over
// rwc, with the given link MTU, and starts the bridge pumps.
func New(rwc *ipv6rwc.ReadWriteCloser, addr netip.Addr, mtu int) (*Underlay, error) {
	dev, net, err := wgnetstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
	if err != nil {
		return nil, fmt.Errorf("netstack: create stack: %w", err)
	}
	u := &Underlay{tun: dev, net: net, rwc: rwc}
	go u.pumpOutbound()
	go u.pumpInbound()
	return u, nil
}

// Net returns the userspace network for opening UDP sockets on the node's
// Yggdrasil address.
func (u *Underlay) Net() *wgnetstack.Net { return u.net }

// pumpOutbound forwards packets the netstack wants to transmit to Yggdrasil.
func (u *Underlay) pumpOutbound() {
	bufs := [][]byte{make([]byte, maxPacket)}
	sizes := []int{0}
	for {
		n, err := u.tun.Read(bufs, sizes, 0)
		if err != nil {
			return // tun closed
		}
		for i := 0; i < n; i++ {
			if _, err := u.rwc.Write(bufs[i][:sizes[i]]); err != nil {
				return
			}
		}
	}
}

// pumpInbound forwards packets Yggdrasil delivers into the netstack.
func (u *Underlay) pumpInbound() {
	defer func() {
		// Tolerate a write landing on an already-closed stack during shutdown.
		_ = recover()
	}()
	buf := make([]byte, maxPacket)
	for {
		n, err := u.rwc.Read(buf)
		if err != nil {
			return // rwc closed by the ygg node
		}
		if u.closed.Load() {
			return
		}
		if _, err := u.tun.Write([][]byte{buf[:n]}, 0); err != nil {
			return
		}
	}
}

// Close stops the pumps and tears down the stack. It does not close the
// underlying ipv6rwc, which is owned by the Yggdrasil node.
func (u *Underlay) Close() error {
	if !u.closed.CompareAndSwap(false, true) {
		return nil
	}
	return u.tun.Close()
}
