// Package wg embeds wireguard-go (userspace) as the single data-plane
// technology across every transport.
//
// Status: STUB (Pass 1). Implementation lands in Pass 2.
//
// Design (verified against golang.zx2c4.com/wireguard):
//
//   - device.NewDevice(tun.Device, conn.Bind, logger), then dev.IpcSet(uapi)
//     and dev.Up(). The inner WireGuard MTU is pinned to 1280 (the guaranteed
//     IPv6 floor) and TCP MSS clamping is applied to avoid double-encapsulation
//     fragmentation.
//   - The conn.Bind is custom: instead of opening a kernel UDP socket it sends
//     WireGuard's UDP datagrams through the Yggdrasil underlay netstack to
//     [serverYggIPv6]:wgPort (see package dataplane).
//   - The tun.Device is the inner interface: on Android it is built from the
//     VpnService fd (tun.CreateUnmonitoredTUNFromFD); on the server it is a
//     real OS tun whose traffic is forwarded + masqueraded to the LAN.
//   - Route mode is expressed purely as AllowedIPs: "lan" -> the server LAN
//     subnet; "full" -> 0.0.0.0/0, ::/0. Switching modes reconfigures the peer.
package wg

import "errors"

// ErrNotImplemented is returned by stub methods until Pass 2.
var ErrNotImplemented = errors.New("wg: not implemented (Pass 2)")

// RouteMode selects which destinations are routed through the tunnel.
type RouteMode string

const (
	// RouteLAN routes only the server's LAN subnet (split tunnel).
	RouteLAN RouteMode = "lan"
	// RouteFull routes all client traffic (0.0.0.0/0, ::/0).
	RouteFull RouteMode = "full"
)

// InnerMTU is the pinned inner WireGuard MTU (IPv6 minimum link MTU).
const InnerMTU = 1280

// Valid reports whether m is a known route mode.
func (m RouteMode) Valid() bool {
	return m == RouteLAN || m == RouteFull
}
