// Package dataplane wires WireGuard over Yggdrasil into a single tunnel.
//
// The flow (do not model this as two parallel VPNs):
//
//	inner tun
//	  -> wireguard-go (encrypts)
//	  -> UDP datagrams addressed to the peer's Yggdrasil IPv6 endpoint
//	  -> Yggdrasil session (encrypts again)
//	  -> Yggdrasil peering socket (on the real internet)
//
// Concretely, in-process and with no OS tun for the underlay:
//
//  1. ygg.Node brings up Yggdrasil; ipv6rwc exposes its raw L3 IPv6 stream.
//  2. netstack.Underlay runs a userspace IPv6 stack bound to the node's ygg
//     address over that stream, offering UDP sockets.
//  3. wireguard-go runs with wg.NewBind, a custom conn.Bind that sends/receives
//     via that netstack UDP socket to [peerYggIPv6]:wgPort.
//  4. The inner tun is supplied by the caller: a netstack tun in tests, the
//     VpnService fd on Android, or a real OS tun on the server.
package dataplane

import (
	"fmt"
	"net/netip"
	"strings"

	"codeberg.org/vonmusl/hyground-core/internal/netstack"
	"codeberg.org/vonmusl/hyground-core/internal/wg"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// State is a snapshot of the data plane, suitable for JSON status reporting.
type State struct {
	YggUp     bool         `json:"ygg_up"`
	TunnelUp  bool         `json:"tunnel_up"`
	RouteMode wg.RouteMode `json:"route_mode"`
}

// Peer describes the remote end of the tunnel.
type Peer struct {
	// PublicKey is the peer's hex-encoded WireGuard public key.
	PublicKey string
	// Endpoint is the peer's WireGuard endpoint, "[yggIPv6]:port".
	Endpoint string
	// AllowedIPs are the inner CIDRs routed to the peer.
	AllowedIPs []string
	// KeepaliveSeconds, if > 0, enables persistent keepalive.
	KeepaliveSeconds int
}

// Config configures a tunnel.
type Config struct {
	// InnerTun is the WireGuard inner interface (netstack, VpnService fd, or OS tun).
	InnerTun tun.Device
	// ListenPort is the WireGuard UDP port opened on the node's ygg address.
	ListenPort uint16
	// PrivateKey is this node's hex-encoded WireGuard private key.
	PrivateKey string
	// Peer is the remote end.
	Peer Peer
	// LogLevel is a wireguard-go device.LogLevel* value.
	LogLevel int
	// LogPrefix is prepended to device log lines (useful to distinguish nodes).
	LogPrefix string
}

// Tunnel is a running WireGuard-over-Yggdrasil tunnel.
type Tunnel struct {
	underlay *netstack.Underlay
	dev      *device.Device
}

// Start brings up the underlay over node and starts WireGuard on top of it.
func Start(node *ygg.Node, cfg Config) (*Tunnel, error) {
	addr, ok := netip.AddrFromSlice(node.Address())
	if !ok {
		return nil, fmt.Errorf("dataplane: invalid ygg address %v", node.Address())
	}

	underlay, err := netstack.New(node.IPv6RWC(), addr, int(node.MTU()))
	if err != nil {
		return nil, err
	}

	bind := wg.NewBind(underlay.Net(), addr)
	prefix := cfg.LogPrefix
	if prefix == "" {
		prefix = "wg "
	}
	dev := device.NewDevice(cfg.InnerTun, bind, device.NewLogger(cfg.LogLevel, prefix))

	if err := dev.IpcSet(uapiConfig(cfg)); err != nil {
		dev.Close()
		_ = underlay.Close()
		return nil, fmt.Errorf("dataplane: configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = underlay.Close()
		return nil, fmt.Errorf("dataplane: bring up device: %w", err)
	}

	return &Tunnel{underlay: underlay, dev: dev}, nil
}

// Stop tears the tunnel down (device first, then the underlay).
func (t *Tunnel) Stop() {
	t.dev.Close() // closes the bind's UDP socket and the inner tun
	_ = t.underlay.Close()
}

// uapiConfig renders the wireguard-go UAPI "set" configuration.
func uapiConfig(cfg Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", cfg.PrivateKey)
	fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	fmt.Fprintf(&b, "public_key=%s\n", cfg.Peer.PublicKey)
	// The server side leaves Endpoint empty: it has no fixed address for the
	// client and learns it from the incoming handshake. Only the client sets an
	// endpoint (and keepalive), so only the client initiates — this avoids the
	// simultaneous-initiation lock-step that perpetually invalidates handshakes.
	if cfg.Peer.Endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", cfg.Peer.Endpoint)
	}
	if cfg.Peer.KeepaliveSeconds > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", cfg.Peer.KeepaliveSeconds)
	}
	for _, cidr := range cfg.Peer.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
	}
	return b.String()
}
