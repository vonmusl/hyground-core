package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadGeneratesAndPersists(t *testing.T) {
	dir := t.TempDir()

	id1, err := Load(dir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if id1.Fingerprint() == "" {
		t.Fatal("empty fingerprint")
	}
	if len(id1.Fingerprint()) != 64 { // 32 bytes hex
		t.Fatalf("fingerprint length = %d, want 64", len(id1.Fingerprint()))
	}

	// Second Load must return the same identity, not regenerate.
	id2, err := Load(dir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if id1.Fingerprint() != id2.Fingerprint() {
		t.Errorf("fingerprint changed across loads: %s != %s", id1.Fingerprint(), id2.Fingerprint())
	}
	if id1.PublicKey() != id2.PublicKey() {
		t.Errorf("public key changed across loads")
	}
}

func TestKeyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err != nil {
		t.Fatalf("Load: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key perm = %o, want 600", perm)
	}

	dinfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dinfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir perm = %o, want 700", perm)
	}
}

func TestTLSCertificateHasLeaf(t *testing.T) {
	dir := t.TempDir()
	id, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cert := id.TLSCertificate()
	if cert.Leaf == nil {
		t.Fatal("certificate leaf not populated")
	}
	if got := SPKIFingerprint(cert.Leaf); got != id.Fingerprint() {
		t.Errorf("SPKIFingerprint(leaf) = %s, want %s", got, id.Fingerprint())
	}
}

func TestDistinctDirsDistinctIdentities(t *testing.T) {
	a, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() == b.Fingerprint() {
		t.Error("independent identities share a fingerprint")
	}
}
