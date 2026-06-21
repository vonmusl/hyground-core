// Package bind is the gomobile-safe facade over hyground-core.
//
// Only gomobile-bindable types cross this boundary: string, []byte, numeric
// types, bool, error, the exported *Core struct, and the callback interfaces
// SocketProtector and StatusListener. No maps, generics, or channels appear in
// any exported signature. Rich state is passed as JSON strings.
//
// The private key never leaves the core: the UI receives only the fingerprint,
// the public key, and authenticated responses from Request.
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
	"net/url"
	"sync"

	"codeberg.org/vonmusl/hyground-core/identity"
	"codeberg.org/vonmusl/hyground-core/internal/wg"
	"codeberg.org/vonmusl/hyground-core/mtls"
)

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
	id *identity.Identity

	mu        sync.Mutex
	protector SocketProtector
	listener  StatusListener
	tunFD     int
	routeMode wg.RouteMode

	// App-plane target for Request. Set via SetServer.
	serverAddr        string
	serverFingerprint string
}

// NewCore loads (or generates) the node identity from dataDir and returns a
// ready facade. The data-plane tunnel is not started until Connect.
func NewCore(dataDir string) (*Core, error) {
	id, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	return &Core{id: id, routeMode: wg.RouteLAN, tunFD: -1}, nil
}

// Fingerprint returns this node's SPKI fingerprint (to be enrolled on the
// server via `hygnd enroll`).
func (c *Core) Fingerprint() string { return c.id.Fingerprint() }

// PublicKey returns this node's hex-encoded ed25519 public key.
func (c *Core) PublicKey() string { return c.id.PublicKey() }

// SetSocketProtector injects the platform socket protector. The core calls it
// for every peering socket it opens (Pass 2).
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

// SetServer configures the app-plane target: the server address (host:port,
// typically the server's Yggdrasil IPv6) and the pinned server fingerprint.
func (c *Core) SetServer(addr, fingerprint string) {
	c.mu.Lock()
	c.serverAddr = addr
	c.serverFingerprint = fingerprint
	c.mu.Unlock()
}

// Connect brings up the data-plane tunnel. (Pass 2.)
func (c *Core) Connect() error {
	c.emitStatus()
	return wg.ErrNotImplemented
}

// Disconnect tears the tunnel down. (Pass 2.)
func (c *Core) Disconnect() error {
	c.emitStatus()
	return wg.ErrNotImplemented
}

// SetRouteMode switches between "lan" (split) and "full" tunnel. The mode is
// recorded now; it takes effect on the tunnel in Pass 2.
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
func (c *Core) Status() string {
	return c.statusJSON()
}

// Request performs an authenticated app-plane call to the configured server
// over mutual TLS and returns the response body. The UI builds the application
// plane on top of this without ever touching the private key.
func (c *Core) Request(method, path string, body []byte) ([]byte, error) {
	c.mu.Lock()
	addr, fp := c.serverAddr, c.serverFingerprint
	c.mu.Unlock()

	if addr == "" || fp == "" {
		return nil, errors.New("bind: server not configured; call SetServer first")
	}

	cfg := mtls.ClientTLSConfig(c.id, fp)
	client := mtls.HTTPClient(cfg)

	u := url.URL{Scheme: "https", Host: addr, Path: path}
	req, err := http.NewRequest(method, u.String(), bytes.NewReader(body))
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

func (c *Core) statusJSON() string {
	c.mu.Lock()
	st := struct {
		Ygg         string `json:"ygg"`
		Tunnel      string `json:"tunnel"`
		RouteMode   string `json:"route_mode"`
		Fingerprint string `json:"fingerprint"`
		Server      string `json:"server,omitempty"`
	}{
		Ygg:         "down",
		Tunnel:      "down",
		RouteMode:   string(c.routeMode),
		Fingerprint: c.id.Fingerprint(),
		Server:      c.serverAddr,
	}
	c.mu.Unlock()

	b, err := json.Marshal(st)
	if err != nil {
		return `{"error":"status marshal failed"}`
	}
	return string(b)
}

func (c *Core) emitStatus() {
	c.mu.Lock()
	l := c.listener
	c.mu.Unlock()
	if l != nil {
		l.OnStatus(c.statusJSON())
	}
}
