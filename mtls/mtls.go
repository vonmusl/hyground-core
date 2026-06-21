// Package mtls builds mutual-TLS configurations whose trust model is
// fingerprint pinning/allowlisting rather than a certificate authority chain.
//
// Both peers present self-signed ed25519 certificates (see package identity).
// Standard chain verification is disabled (InsecureSkipVerify) and replaced by
// a VerifyPeerCertificate callback that compares the peer's SPKI fingerprint
// against an allowlist (server side) or a single pinned value (client side).
// There are no passwords and no CA anywhere in the system.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"codeberg.org/vonmusl/hyground-core/identity"
)

// Authorizer reports whether a peer SPKI fingerprint is trusted.
type Authorizer func(fingerprint string) bool

// Allowlist returns an Authorizer that trusts exactly the given fingerprints.
func Allowlist(fingerprints ...string) Authorizer {
	set := make(map[string]struct{}, len(fingerprints))
	for _, fp := range fingerprints {
		set[fp] = struct{}{}
	}
	return func(fp string) bool {
		_, ok := set[fp]
		return ok
	}
}

// Pin returns an Authorizer that trusts a single fingerprint. It is the client
// equivalent of an allowlist of size one (the pinned server identity).
func Pin(fingerprint string) Authorizer {
	return func(fp string) bool { return fp == fingerprint }
}

// ServerTLSConfig returns a TLS 1.3 config that presents id's certificate,
// requires a client certificate, and authorizes the client by SPKI
// fingerprint via authz.
func ServerTLSConfig(id *identity.Identity, authz Authorizer) *tls.Config {
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{id.TLSCertificate()},
		ClientAuth:            tls.RequireAnyClientCert,
		InsecureSkipVerify:    true, // verification is done by VerifyPeerCertificate
		VerifyPeerCertificate: verifyFingerprint(authz),
	}
}

// ClientTLSConfig returns a TLS 1.3 config that presents id's certificate and
// pins the server to the given SPKI fingerprint.
func ClientTLSConfig(id *identity.Identity, serverFingerprint string) *tls.Config {
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{id.TLSCertificate()},
		InsecureSkipVerify:    true, // verification is done by VerifyPeerCertificate
		VerifyPeerCertificate: verifyFingerprint(Pin(serverFingerprint)),
	}
}

func verifyFingerprint(authz Authorizer) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("mtls: peer presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("mtls: parse peer certificate: %w", err)
		}
		fp := identity.SPKIFingerprint(cert)
		if !authz(fp) {
			return fmt.Errorf("mtls: peer fingerprint %s not authorized", fp)
		}
		return nil
	}
}

// HTTPClient returns an *http.Client whose transport pins the server using cfg.
func HTTPClient(cfg *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg},
	}
}
