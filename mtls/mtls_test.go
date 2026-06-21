package mtls

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"codeberg.org/vonmusl/hyground-core/identity"
)

func newIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Load(t.TempDir())
	if err != nil {
		t.Fatalf("identity.Load: %v", err)
	}
	return id
}

// startServer spins an httptest TLS server that authorizes clients via authz.
func startServer(t *testing.T, server *identity.Identity, authz Authorizer) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}))
	srv.TLS = ServerTLSConfig(server, authz)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(client *http.Client, url string) (int, string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

func TestAllowlistedClientAccepted(t *testing.T) {
	server := newIdentity(t)
	client := newIdentity(t)

	srv := startServer(t, server, Allowlist(client.Fingerprint()))
	cfg := ClientTLSConfig(client, server.Fingerprint())

	status, body, err := get(HTTPClient(cfg), srv.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if status != http.StatusOK || body != "ok" {
		t.Fatalf("status=%d body=%q, want 200 ok", status, body)
	}
}

func TestUnknownClientRejected(t *testing.T) {
	server := newIdentity(t)
	client := newIdentity(t)
	stranger := newIdentity(t)

	// Server only allows `client`, but `stranger` connects.
	srv := startServer(t, server, Allowlist(client.Fingerprint()))
	cfg := ClientTLSConfig(stranger, server.Fingerprint())

	if _, _, err := get(HTTPClient(cfg), srv.URL); err == nil {
		t.Fatal("expected handshake failure for unauthorized client, got success")
	}
}

func TestServerPinMismatchRejected(t *testing.T) {
	server := newIdentity(t)
	client := newIdentity(t)
	wrong := newIdentity(t)

	srv := startServer(t, server, Allowlist(client.Fingerprint()))
	// Client pins the wrong server fingerprint.
	cfg := ClientTLSConfig(client, wrong.Fingerprint())

	if _, _, err := get(HTTPClient(cfg), srv.URL); err == nil {
		t.Fatal("expected failure on server pin mismatch, got success")
	}
}

func TestEnforcesTLS13(t *testing.T) {
	server := newIdentity(t)
	cfg := ServerTLSConfig(server, Allowlist())
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("server MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
}
