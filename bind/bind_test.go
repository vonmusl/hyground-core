package bind

import (
	"encoding/json"
	"testing"
)

func newCore(t *testing.T) *Core {
	t.Helper()
	c, err := NewCore(t.TempDir())
	if err != nil {
		t.Fatalf("NewCore: %v", err)
	}
	return c
}

func TestIdentityAndKeys(t *testing.T) {
	c := newCore(t)
	if len(c.Fingerprint()) != 64 {
		t.Errorf("fingerprint length = %d, want 64", len(c.Fingerprint()))
	}
	if len(c.WGPublicKey()) != 64 {
		t.Errorf("wg public key length = %d, want 64", len(c.WGPublicKey()))
	}
}

func TestWGKeyPersists(t *testing.T) {
	dir := t.TempDir()
	c1, err := NewCore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewCore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c1.WGPublicKey() != c2.WGPublicKey() {
		t.Error("WireGuard key changed across loads")
	}
}

func TestStatusJSON(t *testing.T) {
	c := newCore(t)
	var st struct {
		Tunnel      string `json:"tunnel"`
		RouteMode   string `json:"route_mode"`
		WGPublicKey string `json:"wg_public_key"`
	}
	if err := json.Unmarshal([]byte(c.Status()), &st); err != nil {
		t.Fatalf("status not valid JSON: %v", err)
	}
	if st.Tunnel != "down" {
		t.Errorf("tunnel = %q, want down", st.Tunnel)
	}
	if st.RouteMode != "lan" {
		t.Errorf("route_mode = %q, want lan", st.RouteMode)
	}
	if st.WGPublicKey != c.WGPublicKey() {
		t.Error("status wg_public_key mismatch")
	}
}

func TestRouteModeValidation(t *testing.T) {
	c := newCore(t)
	if err := c.SetRouteMode("full"); err != nil {
		t.Errorf("SetRouteMode(full): %v", err)
	}
	if err := c.SetRouteMode("lan"); err != nil {
		t.Errorf("SetRouteMode(lan): %v", err)
	}
	if err := c.SetRouteMode("bogus"); err == nil {
		t.Error("SetRouteMode(bogus) should fail")
	}
}

func TestConnectRequiresConfig(t *testing.T) {
	c := newCore(t)
	if err := c.Connect(); err == nil {
		t.Error("Connect without tun fd should fail")
	}
	if _, err := c.Request("GET", "/diag", nil); err == nil {
		t.Error("Request without server should fail")
	}
}

func TestAllowedIPs(t *testing.T) {
	full := allowedIPs("full", "192.168.1.0/24")
	if len(full) != 2 || full[0] != "0.0.0.0/0" {
		t.Errorf("full allowed IPs = %v", full)
	}
	lan := allowedIPs("lan", "192.168.1.0/24")
	if len(lan) != 2 || lan[0] != "10.10.0.0/24" || lan[1] != "192.168.1.0/24" {
		t.Errorf("lan allowed IPs = %v, want [10.10.0.0/24 192.168.1.0/24]", lan)
	}
}
