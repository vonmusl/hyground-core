// Package identity manages the node's cryptographic identity.
//
// A hyground node is identified by a long-lived ed25519 keypair. From that key
// we derive a self-signed ed25519 X.509 certificate used for mutual TLS. The
// private key never leaves this package's process: callers receive only the
// TLS certificate (for handshakes), the public key, and a fingerprint.
//
// The fingerprint is the SHA-256 of the certificate's SubjectPublicKeyInfo
// (SPKI), hex-encoded. Anchoring on the SPKI rather than the full certificate
// DER means the fingerprint is stable even if the certificate is regenerated
// (new serial, new validity window) from the same key.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	keyFileName  = "identity.key"
	certFileName = "identity.crt"

	// certValidity is intentionally long: trust is anchored on the key via
	// fingerprint pinning/allowlisting, not on certificate expiry.
	certValidity = 100 * 365 * 24 * time.Hour
)

// Identity is a node's persistent cryptographic identity. It is safe to read
// concurrently; it is immutable after Load.
type Identity struct {
	priv ed25519.PrivateKey
	cert tls.Certificate
	leaf *x509.Certificate
}

// Load returns the identity stored in dir, generating and persisting a fresh
// one if none exists. The directory is created with 0700 and key material is
// written with 0600.
func Load(dir string) (*Identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("identity: create data dir: %w", err)
	}
	keyPath := filepath.Join(dir, keyFileName)
	certPath := filepath.Join(dir, certFileName)

	if fileExists(keyPath) && fileExists(certPath) {
		return load(keyPath, certPath)
	}
	return generate(keyPath, certPath)
}

func load(keyPath, certPath string) (*Identity, error) {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("identity: read key: %w", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("identity: read cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("identity: invalid key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: parse key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: key is %T, want ed25519", key)
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("identity: load keypair: %w", err)
	}
	return newIdentity(priv, cert)
}

func generate(keyPath, certPath string) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate key: %w", err)
	}

	certDER, err := selfSignedCert(pub, priv)
	if err != nil {
		return nil, err
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("identity: marshal key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("identity: write key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return nil, fmt.Errorf("identity: write cert: %w", err)
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("identity: assemble keypair: %w", err)
	}
	return newIdentity(priv, cert)
}

func selfSignedCert(pub ed25519.PublicKey, priv ed25519.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("identity: serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "hyground"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("identity: create cert: %w", err)
	}
	return der, nil
}

func newIdentity(priv ed25519.PrivateKey, cert tls.Certificate) (*Identity, error) {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("identity: parse leaf: %w", err)
		}
		cert.Leaf = leaf
	}
	return &Identity{priv: priv, cert: cert, leaf: leaf}, nil
}

// TLSCertificate returns the certificate (with private key) for use in a
// tls.Config. The returned value shares the underlying private key; callers
// must not mutate it.
func (id *Identity) TLSCertificate() tls.Certificate {
	return id.cert
}

// Fingerprint returns the hex-encoded SHA-256 of the certificate SPKI.
func (id *Identity) Fingerprint() string {
	return SPKIFingerprint(id.leaf)
}

// PublicKey returns the hex-encoded ed25519 public key.
func (id *Identity) PublicKey() string {
	return hex.EncodeToString(id.priv.Public().(ed25519.PublicKey))
}

// SPKIFingerprint returns the hex-encoded SHA-256 of the certificate's
// SubjectPublicKeyInfo. It is the canonical identifier used in allowlists and
// for server pinning.
func SPKIFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
