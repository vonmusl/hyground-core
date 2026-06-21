// Package ygg embeds the Yggdrasil network as a library to provide the
// transport underlay for hyground's data plane.
//
// Design (against yggdrasil-network/yggdrasil-go v0.5.x, src/core):
//
//   - A node is created with core.New(cert, logger, opts...). The cert's
//     ed25519 key is the node identity; the node's overlay address (an
//     [200::/7] IPv6) derives from its public key. We reuse the hyground
//     identity certificate so the ygg address is tied to the node key.
//   - Peering uses real OS sockets to public peers. On Android each such socket
//     must be passed to a socket protector so it escapes the VpnService tun;
//     that injection point is added in the Android pass.
//   - Raw L3 IPv6 packets are read/written in-process via
//     ipv6rwc.NewReadWriteCloser(core) — no OS tun is required. The data plane
//     runs a userspace netstack over this stream (see package netstack).
package ygg

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
)

// ErrNoCertificate is returned when Options lacks an ed25519 certificate.
var ErrNoCertificate = errors.New("ygg: an ed25519 certificate is required")

// Options configures a Yggdrasil node.
type Options struct {
	// Cert is the node's ed25519 certificate (its key is the node identity).
	Cert tls.Certificate
	// Peers are Yggdrasil peer URIs to connect out to (e.g. "tls://host:port").
	Peers []string
	// Listen are URIs to accept inbound peerings on (e.g. "tls://0.0.0.0:0").
	Listen []string
	// AllowedPublicKeys, if non-empty, restricts which peers may connect.
	AllowedPublicKeys []ed25519.PublicKey
	// Logger receives Yggdrasil log output; nil discards it.
	Logger core.Logger
}

// Node is a running Yggdrasil node exposing an in-process L3 IPv6 stream.
type Node struct {
	core      *core.Core
	rwc       *ipv6rwc.ReadWriteCloser
	listeners []*core.Listener
}

// New brings up a Yggdrasil node from opts.
func New(opts Options) (*Node, error) {
	if len(opts.Cert.Certificate) == 0 || opts.Cert.PrivateKey == nil {
		return nil, ErrNoCertificate
	}

	logger := opts.Logger
	if logger == nil {
		logger = discardLogger{}
	}

	setup := make([]core.SetupOption, 0, len(opts.Peers)+len(opts.Listen)+len(opts.AllowedPublicKeys))
	for _, p := range opts.Peers {
		setup = append(setup, core.Peer{URI: p})
	}
	for _, l := range opts.Listen {
		setup = append(setup, core.ListenAddress(l))
	}
	for _, pk := range opts.AllowedPublicKeys {
		setup = append(setup, core.AllowedPublicKey(pk))
	}

	cert := opts.Cert
	c, err := core.New(&cert, logger, setup...)
	if err != nil {
		return nil, fmt.Errorf("ygg: core.New: %w", err)
	}

	return &Node{
		core: c,
		rwc:  ipv6rwc.NewReadWriteCloser(c),
	}, nil
}

// Listen adds an inbound peering listener and returns its actual address as a
// "host:port" string (useful when binding to port 0).
func (n *Node) Listen(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", fmt.Errorf("ygg: parse listen uri %q: %w", uri, err)
	}
	lis, err := n.core.Listen(u, "")
	if err != nil {
		return "", fmt.Errorf("ygg: listen %q: %w", uri, err)
	}
	n.listeners = append(n.listeners, lis)
	return lis.Addr().String(), nil
}

// AddPeer connects out to a peer URI.
func (n *Node) AddPeer(uri string) error {
	u, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("ygg: parse peer uri %q: %w", uri, err)
	}
	if err := n.core.AddPeer(u, ""); err != nil {
		return fmt.Errorf("ygg: add peer %q: %w", uri, err)
	}
	return nil
}

// Address returns the node's Yggdrasil IPv6 address.
func (n *Node) Address() net.IP { return n.core.Address() }

// PublicKey returns the node's ed25519 public key.
func (n *Node) PublicKey() ed25519.PublicKey { return n.core.PublicKey() }

// IPv6RWC returns the in-process L3 IPv6 read/write stream.
func (n *Node) IPv6RWC() *ipv6rwc.ReadWriteCloser { return n.rwc }

// MTU returns the Yggdrasil overlay MTU.
func (n *Node) MTU() uint64 { return n.core.MTU() }

// PeerCount returns the number of currently connected peers.
func (n *Node) PeerCount() int { return len(n.core.GetPeers()) }

// Stop tears the node down.
func (n *Node) Stop() {
	for _, lis := range n.listeners {
		if lis.Cancel != nil {
			lis.Cancel()
		}
	}
	_ = n.rwc.Close()
	n.core.Stop()
}
