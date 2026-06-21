// Package ygg embeds the Yggdrasil network as a library to provide the
// transport underlay for hyground's data plane.
//
// Status: STUB (Pass 1). The interface below captures the intended surface;
// the implementation lands in Pass 2.
//
// Design (verified against yggdrasil-network/yggdrasil-go, src/core):
//
//   - Bring up a node with core.New(cert, logger, opts...). Peers are supplied
//     as setup options / (*Core).AddPeer(url). Outbound peering uses real OS
//     sockets to public peers; on Android each such socket must be passed to
//     SocketProtector.Protect(fd) so it escapes the VpnService tun (otherwise
//     the underlay routes through itself — the full-tunnel loop).
//   - The node's overlay address comes from (*Core).Address() (an [200::/7]
//     IPv6). This is the address WireGuard dials as its endpoint.
//   - Raw L3 IPv6 packets are read/written in-process via
//     ipv6rwc.NewReadWriteCloser(core) — no OS tun is required. A gVisor
//     netstack bound to Address() over this stream yields the userspace UDP
//     socket that WireGuard's custom conn.Bind uses (see package dataplane).
package ygg

import "errors"

// ErrNotImplemented is returned by stub methods until Pass 2.
var ErrNotImplemented = errors.New("ygg: not implemented (Pass 2)")

// Protector escapes a socket fd from a VPN tun. On Android it wraps
// VpnService.protect(fd); elsewhere it is a no-op.
type Protector interface {
	Protect(fd int) bool
}

// Node is a running Yggdrasil node.
type Node interface {
	// Address returns the node's Yggdrasil IPv6 address as a string.
	Address() (string, error)
	// Stop tears the node down.
	Stop() error
}
