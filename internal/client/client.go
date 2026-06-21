// Package client orchestrates the hyground client data plane: it brings up a
// Yggdrasil node and a WireGuard-over-Yggdrasil tunnel to the server.
//
// It is the testable core behind the gomobile bind/ facade. The inner tun is
// supplied by the caller — a netstack tun in tests, or a tun built from the
// VpnService fd on Android — so this package has no platform dependencies.
package client

import (
	"crypto/tls"
	"fmt"
	"net"

	"codeberg.org/vonmusl/hyground-core/internal/dataplane"
	"codeberg.org/vonmusl/hyground-core/internal/ygg"
	"golang.zx2c4.com/wireguard/tun"
)

// defaultKeepalive keeps the client->server path warm through NAT and keeps the
// server's notion of the client endpoint fresh.
const defaultKeepalive = 25

// Config configures a client connection.
type Config struct {
	// Cert is the node's ed25519 identity certificate (drives the ygg address).
	Cert tls.Certificate
	// Peers are Yggdrasil peer URIs to reach the network.
	Peers []string
	// InnerTun is the WireGuard inner interface (netstack or VpnService fd).
	InnerTun tun.Device
	// ListenPort is the local WireGuard UDP port on the node's ygg address.
	ListenPort uint16
	// WGPrivateKey is the client's hex-encoded WireGuard private key.
	WGPrivateKey string
	// ServerWGPublicKey is the server's hex-encoded WireGuard public key.
	ServerWGPublicKey string
	// ServerWGEndpoint is the server's WireGuard endpoint, "[serverYgg]:port".
	ServerWGEndpoint string
	// AllowedIPs are the destinations routed through the tunnel (route mode).
	AllowedIPs []string
	// LogLevel is a wireguard-go device.LogLevel* value.
	LogLevel int
}

// Client is a running client connection (Yggdrasil node + tunnel).
type Client struct {
	node   *ygg.Node
	tunnel *dataplane.Tunnel
}

// Connect brings up Yggdrasil and the tunnel to the server.
func Connect(cfg Config) (*Client, error) {
	if cfg.InnerTun == nil {
		return nil, fmt.Errorf("client: inner tun is required")
	}
	node, err := ygg.New(ygg.Options{Cert: cfg.Cert, Peers: cfg.Peers})
	if err != nil {
		return nil, err
	}

	tunnel, err := dataplane.Start(node, dataplane.Config{
		InnerTun:   cfg.InnerTun,
		ListenPort: cfg.ListenPort,
		PrivateKey: cfg.WGPrivateKey,
		LogLevel:   cfg.LogLevel,
		Peer: dataplane.Peer{
			PublicKey:        cfg.ServerWGPublicKey,
			Endpoint:         cfg.ServerWGEndpoint,
			AllowedIPs:       cfg.AllowedIPs,
			KeepaliveSeconds: defaultKeepalive,
		},
	})
	if err != nil {
		node.Stop()
		return nil, err
	}
	return &Client{node: node, tunnel: tunnel}, nil
}

// YggAddress returns the client's Yggdrasil IPv6 address.
func (c *Client) YggAddress() net.IP { return c.node.Address() }

// PeerCount returns the number of connected Yggdrasil peers.
func (c *Client) PeerCount() int { return c.node.PeerCount() }

// Stop tears down the tunnel and the Yggdrasil node.
func (c *Client) Stop() {
	c.tunnel.Stop()
	c.node.Stop()
}
