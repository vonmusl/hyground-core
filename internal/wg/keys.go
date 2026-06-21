package wg

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Keypair is a hex-encoded WireGuard (Curve25519) keypair. These are distinct
// from the node's ed25519 identity key: WireGuard uses Curve25519.
type Keypair struct {
	Private string
	Public  string
}

// GenerateKeypair creates a new WireGuard keypair, hex-encoded for the UAPI.
func GenerateKeypair() (Keypair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return Keypair{}, fmt.Errorf("wg: read random: %w", err)
	}
	// Curve25519 clamping.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return Keypair{}, fmt.Errorf("wg: derive public key: %w", err)
	}
	return Keypair{
		Private: hex.EncodeToString(priv[:]),
		Public:  hex.EncodeToString(pub),
	}, nil
}

// KeypairFromPrivate derives the public key for a hex-encoded private key.
func KeypairFromPrivate(hexPriv string) (Keypair, error) {
	priv, err := hex.DecodeString(strings.TrimSpace(hexPriv))
	if err != nil {
		return Keypair{}, fmt.Errorf("wg: decode private key: %w", err)
	}
	if len(priv) != 32 {
		return Keypair{}, fmt.Errorf("wg: private key is %d bytes, want 32", len(priv))
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return Keypair{}, fmt.Errorf("wg: derive public key: %w", err)
	}
	return Keypair{Private: hex.EncodeToString(priv), Public: hex.EncodeToString(pub)}, nil
}

// LoadOrCreateKeypair returns the keypair stored at path, generating and
// persisting (0600) a new one if absent.
func LoadOrCreateKeypair(path string) (Keypair, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return KeypairFromPrivate(string(data))
	}
	if !os.IsNotExist(err) {
		return Keypair{}, fmt.Errorf("wg: read key %s: %w", path, err)
	}
	kp, err := GenerateKeypair()
	if err != nil {
		return Keypair{}, err
	}
	if err := os.WriteFile(path, []byte(kp.Private+"\n"), 0o600); err != nil {
		return Keypair{}, fmt.Errorf("wg: write key %s: %w", path, err)
	}
	return kp, nil
}
