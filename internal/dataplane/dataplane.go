// Package dataplane wires WireGuard over Yggdrasil into a single tunnel.
//
// Status: STUB (Pass 1). Implementation lands in Pass 2.
//
// The flow (do not model this as two parallel VPNs):
//
//	system tun
//	  -> wireguard-go (encrypts)
//	  -> UDP datagrams addressed to the server's Yggdrasil IPv6 endpoint
//	  -> Yggdrasil session (encrypts again)
//	  -> Yggdrasil peering socket (on the real internet)
//
// Concretely, in-process and with no OS tun for the underlay:
//
//  1. ygg.Node brings up Yggdrasil; ipv6rwc exposes its raw L3 IPv6 stream.
//  2. A gVisor netstack bound to the node's ygg address consumes that stream
//     and offers userspace UDP sockets (template: wireguard-go tun/netstack).
//  3. wireguard-go runs with a custom conn.Bind that sends/receives via that
//     netstack UDP socket to [serverYggIPv6]:wgPort.
//  4. The inner tun is the VpnService fd (Android) or a real OS tun (server,
//     with ip_forward + MASQUERADE for full-tunnel LAN egress).
package dataplane

import (
	"errors"

	"codeberg.org/vonmusl/hyground-core/internal/wg"
)

// ErrNotImplemented is returned by stub methods until Pass 2.
var ErrNotImplemented = errors.New("dataplane: not implemented (Pass 2)")

// State is a snapshot of the data plane, suitable for JSON status reporting.
type State struct {
	YggUp     bool         `json:"ygg_up"`
	TunnelUp  bool         `json:"tunnel_up"`
	RouteMode wg.RouteMode `json:"route_mode"`
}
