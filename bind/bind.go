// Package bind is the gomobile-safe facade over hyground-core.
//
// Only gomobile-bindable types cross this boundary: string, []byte, numeric
// types, bool, error, the exported *Core struct, and the callback interfaces
// SocketProtector and StatusListener. No maps, generics, or channels appear in
// any exported signature. Rich state is passed as JSON strings.
//
// The private key never leaves the core: the UI receives only fingerprints, the
// WireGuard public key, and authenticated responses from Request.
//
// Build for Android with:
//
//	gomobile bind -target=android -androidapi 24 -o hyground.aar ./bind
package bind

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/client"
	"codeberg.org/vonmusl/hyground-core/internal/wg"
	"codeberg.org/vonmusl/hyground-core/mtls"
	"golang.zx2c4.com/wireguard/tun"
)

// wgPort is the fixed WireGuard UDP port used on both ends, over Yggdrasil.
const wgPort = 51820

// innerSubnet is the tunnel's inner address range (client and server inner
// addresses live here). It is always routed through the tunnel so the app plane
// can reach the server's inner address in either route mode.
const innerSubnet = "10.10.0.0/24"

// SocketProtector escapes a socket fd from the platform VPN tun. On Android it
// is implemented by calling VpnService.protect(fd).
type SocketProtector interface {
	Protect(fd int) bool
}

// StatusListener receives status updates as JSON strings.
type StatusListener interface {
	OnStatus(json string)
}

// Core is the single entry point the UI holds. Construct it with NewCore.
type Core struct {
	id    *identity.Identity
	wgKey wg.Keypair

	mu        sync.Mutex
	protector SocketProtector
	listener  StatusListener
	tunFD     int
	routeMode wg.RouteMode

	// Yggdrasil peers and server data-plane parameters.
	yggPeers      []string
	serverYggAddr string
	serverWGKey   string
	lanSubnet     string

	// App-plane target for Request (server inner address + pinned fingerprint).
	serverAddr        string
	serverFingerprint string

	// Active connection, nil when disconnected.
	conn *client.Client
}

// NewCore loads (or generates) the node identity and WireGuard key from
// dataDir and returns a ready facade. The tunnel is not started until Connect.
func NewCore(dataDir string) (*Core, error) {
	id, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	wgKey, err := wg.LoadOrCreateKeypair(filepath.Join(dataDir, "wg.key"))
	if err != nil {
		return nil, err
	}
	return &Core{id: id, wgKey: wgKey, routeMode: wg.RouteLAN, tunFD: -1}, nil
}

// Fingerprint returns this node's SPKI fingerprint (mutual-TLS identity).
func (c *Core) Fingerprint() string { return c.id.Fingerprint() }

// PublicKey returns this node's hex-encoded ed25519 public key.
func (c *Core) PublicKey() string { return c.id.PublicKey() }

// WGPublicKey returns this node's WireGuard public key, to be enrolled as a
// peer on the server.
func (c *Core) WGPublicKey() string { return c.wgKey.Public }

// SetSocketProtector injects the platform socket protector.
func (c *Core) SetSocketProtector(p SocketProtector) {
	c.mu.Lock()
	c.protector = p
	c.mu.Unlock()
}

// SetStatusListener registers a callback for status updates.
func (c *Core) SetStatusListener(l StatusListener) {
	c.mu.Lock()
	c.listener = l
	c.mu.Unlock()
}

// SetTunFD hands the core the file descriptor of the VpnService tun.
func (c *Core) SetTunFD(fd int) {
	c.mu.Lock()
	c.tunFD = fd
	c.mu.Unlock()
}

// AddYggPeer adds a Yggdrasil peer URI (e.g. "tls://host:port").
func (c *Core) AddYggPeer(uri string) {
	c.mu.Lock()
	c.yggPeers = append(c.yggPeers, uri)
	c.mu.Unlock()
}

// SetTunnel configures the data-plane target: the server's Yggdrasil address
// (the WireGuard endpoint), the server's WireGuard public key, and the server
// LAN subnet routed in split ("lan") mode.
func (c *Core) SetTunnel(serverYggAddr, serverWGPublicKey, lanSubnet string) {
	c.mu.Lock()
	c.serverYggAddr = serverYggAddr
	c.serverWGKey = serverWGPublicKey
	c.lanSubnet = lanSubnet
	c.mu.Unlock()
}

// SetServer configures the app-plane target for Request: the server's address
// (host:port, reachable through the tunnel) and its pinned fingerprint.
func (c *Core) SetServer(addr, fingerprint string) {
	c.mu.Lock()
	c.serverAddr = addr
	c.serverFingerprint = fingerprint
	c.mu.Unlock()
}

// Connect brings up Yggdrasil and the WireGuard-over-Yggdrasil tunnel using the
// VpnService tun fd. The fd, server address, and server WireGuard key must be
// set first.
func (c *Core) Connect() error {
	c.mu.Lock()
	if c.conn != nil {
		c.mu.Unlock()
		return errors.New("bind: already connected")
	}
	fd := c.tunFD
	cfg := client.Config{
		Cert:              c.id.TLSCertificate(),
		Peers:             append([]string(nil), c.yggPeers...),
		ListenPort:        wgPort,
		WGPrivateKey:      c.wgKey.Private,
		ServerWGPublicKey: c.serverWGKey,
		ServerWGEndpoint:  fmt.Sprintf("[%s]:%d", c.serverYggAddr, wgPort),
		AllowedIPs:        allowedIPs(c.routeMode, c.lanSubnet),
	}
	c.mu.Unlock()

	if fd < 0 {
		return errors.New("bind: tun fd not set; call SetTunFD first")
	}
	if cfg.ServerWGPublicKey == "" || c.serverYggAddr == "" {
		return errors.New("bind: server not configured; call SetTunnel first")
	}

	innerTun, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return fmt.Errorf("bind: open tun fd: %w", err)
	}
	cfg.InnerTun = innerTun

	conn, err := client.Connect(cfg)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	c.emitStatus()
	return nil
}

// Disconnect tears the tunnel down.
func (c *Core) Disconnect() error {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		conn.Stop()
	}
	c.emitStatus()
	return nil
}

// SetRouteMode switches between "lan" (split) and "full" tunnel. If connected,
// it must be re-applied by reconnecting (Pass 4 adds live reconfiguration).
func (c *Core) SetRouteMode(mode string) error {
	m := wg.RouteMode(mode)
	if !m.Valid() {
		return fmt.Errorf("bind: invalid route mode %q (want \"lan\" or \"full\")", mode)
	}
	c.mu.Lock()
	c.routeMode = m
	c.mu.Unlock()
	c.emitStatus()
	return nil
}

// Status returns a JSON snapshot of the core state.
func (c *Core) Status() string { return c.statusJSON() }

// Request performs an authenticated app-plane call to the configured server
// over mutual TLS and returns the response body. On Android the server address
// is reached through the tunnel by the platform network.
func (c *Core) Request(method, path string, body []byte) ([]byte, error) {
	c.mu.Lock()
	addr, fp := c.serverAddr, c.serverFingerprint
	c.mu.Unlock()

	if addr == "" || fp == "" {
		return nil, errors.New("bind: server not configured; call SetServer first")
	}

	client := mtls.HTTPClient(mtls.ClientTLSConfig(c.id, fp))
	// path may include a query string (e.g. "/fs?path=/srv"); build the full URL
	// so it is preserved rather than percent-escaped as a path segment.
	req, err := http.NewRequest(method, "https://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("bind: build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bind: request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("bind: read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return respBody, fmt.Errorf("bind: server returned %s", resp.Status)
	}
	return respBody, nil
}

// allowedIPs maps a route mode to WireGuard AllowedIPs.
func allowedIPs(mode wg.RouteMode, lanSubnet string) []string {
	if mode == wg.RouteFull {
		return []string{"0.0.0.0/0", "::/0"}
	}
	// Split tunnel: the inner subnet (for the app plane) plus the server LAN.
	ips := []string{innerSubnet}
	if lanSubnet != "" {
		ips = append(ips, lanSubnet)
	}
	return ips
}

func (c *Core) statusJSON() string {
	c.mu.Lock()
	connected := c.conn != nil
	peers := 0
	if c.conn != nil {
		peers = c.conn.PeerCount()
	}
	st := struct {
		Ygg         string `json:"ygg"`
		Tunnel      string `json:"tunnel"`
		Peers       int    `json:"peers"`
		RouteMode   string `json:"route_mode"`
		Fingerprint string `json:"fingerprint"`
		WGPublicKey string `json:"wg_public_key"`
		Server      string `json:"server,omitempty"`
	}{
		Ygg:         upDown(connected && peers > 0),
		Tunnel:      upDown(connected),
		Peers:       peers,
		RouteMode:   string(c.routeMode),
		Fingerprint: c.id.Fingerprint(),
		WGPublicKey: c.wgKey.Public,
		Server:      c.serverAddr,
	}
	c.mu.Unlock()

	b, err := json.Marshal(st)
	if err != nil {
		return `{"error":"status marshal failed"}`
	}
	return string(b)
}

func upDown(up bool) string {
	if up {
		return "up"
	}
	return "down"
}

func (c *Core) emitStatus() {
	c.mu.Lock()
	l := c.listener
	c.mu.Unlock()
	if l != nil {
		l.OnStatus(c.statusJSON())
	}
}
