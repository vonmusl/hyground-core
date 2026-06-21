package wg

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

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
