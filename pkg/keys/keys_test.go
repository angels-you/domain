package keys

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// selectorRe matches a YYYYMMDD selector.
var selectorRe = regexp.MustCompile(`^\d{8}$`)

// quotedRe matches one quoted TXT string.
var quotedRe = regexp.MustCompile(`"([^"]*)"`)

// mustNew returns new keys or fails the test.
func mustNew(t *testing.T, domain string, bits int) *Keys {
	t.Helper()
	k, err := New(domain, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// parsePrivate parses the PEM private key or fails the test.
func parsePrivate(t *testing.T, data []byte) *rsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatal("private key is not RSA PRIVATE KEY PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// publicPEM returns the PKIX PEM encoding of the public key.
func publicPEM(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// dkimLine returns the zone line of the DKIM record.
func dkimLine(t *testing.T, k *Keys) string {
	t.Helper()
	prefix := k.Selector + "._domainkey." + k.Domain + "."
	for _, line := range strings.Split(string(k.Zone()), "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	t.Fatalf("no %s in zone", prefix)
	return ""
}

// TestNew checks the generated key, its encodings and the derived fields.
func TestNew(t *testing.T) {
	for _, bits := range []int{1024, 2048, 4096} {
		k := mustNew(t, "angels.you", bits)
		key := parsePrivate(t, k.Private)
		if key.N.BitLen() != bits || k.Bits != bits {
			t.Errorf("%d: key has %d bits, Bits %d", bits, key.N.BitLen(), k.Bits)
		}
		if !bytes.Equal(k.Public, publicPEM(t, key)) {
			t.Errorf("%d: public key differs from the private key", bits)
		}

		_, value, ok := strings.Cut(k.DKIM, "p=")
		if !ok {
			t.Fatalf("%d: no p= in %q", bits, k.DKIM)
		}
		der, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		if !key.PublicKey.Equal(pub) {
			t.Errorf("%d: DKIM key differs from the private key", bits)
		}
		if !strings.HasPrefix(k.DKIM, "v=DKIM1; k=rsa; p=") || strings.Contains(k.DKIM, `"`) {
			t.Errorf("%d: DKIM %q", bits, k.DKIM)
		}
		if !selectorRe.MatchString(k.Selector) {
			t.Errorf("selector %q", k.Selector)
		}
		if k.Helo != "mail.angels.you" {
			t.Errorf("helo %q", k.Helo)
		}
	}
}

// TestNewRandom checks that two calls give different keys.
func TestNewRandom(t *testing.T) {
	k1 := mustNew(t, "angels.you", 1024)
	k2 := mustNew(t, "angels.you", 1024)
	if bytes.Equal(k1.Private, k2.Private) {
		t.Error("random keys are equal")
	}
}

// TestNewBits checks that unsupported key sizes are rejected.
func TestNewBits(t *testing.T) {
	for _, bits := range []int{0, 512, 3072} {
		if _, err := New("angels.you", bits); err == nil {
			t.Errorf("bits %d: expected error", bits)
		}
	}
}

// TestNormalize checks the domain normalisation.
func TestNormalize(t *testing.T) {
	k := mustNew(t, "Angels.You.", 1024)
	if k.Domain != "angels.you" || k.Helo != "mail.angels.you" {
		t.Errorf("domain %q, helo %q", k.Domain, k.Helo)
	}
}

// TestInvalidDomain checks that invalid domains are rejected.
func TestInvalidDomain(t *testing.T) {
	bad := []string{
		"", "localhost", "a/b.com", "../x.com", "-a.com", "a-.com", "a..com",
		"exa mple.com", strings.Repeat("a", 64) + ".com",
	}
	for _, domain := range bad {
		if _, err := New(domain, 1024); err == nil {
			t.Errorf("%q: expected error", domain)
		}
	}
}

// TestZone checks the zone file and the splitting of long TXT values.
func TestZone(t *testing.T) {
	for _, bits := range []int{1024, 2048, 4096} {
		k := mustNew(t, "angels.you", bits)
		line := dkimLine(t, k)
		matches := quotedRe.FindAllStringSubmatch(line, -1)
		joined := ""
		for _, m := range matches {
			if len(m[1]) > 255 {
				t.Errorf("%d: TXT string of %d bytes", bits, len(m[1]))
			}
			joined += m[1]
		}
		if joined != k.DKIM {
			t.Errorf("%d: joined strings differ from the DKIM value", bits)
		}
		switch bits {
		case 1024:
			if len(matches) != 1 {
				t.Errorf("1024: %d strings", len(matches))
			}
		case 2048:
			if len(matches) < 2 {
				t.Errorf("2048: %d strings", len(matches))
			}
		}
	}
}

// TestHelp checks the setup guide.
func TestHelp(t *testing.T) {
	for _, bits := range []int{1024, 2048} {
		k := mustNew(t, "angels.you", bits)
		help := string(k.Help())
		for _, want := range []string{k.DKIM, "angels.you.key", "RSA " + string(rune('0'+bits/1000)), k.Selector + "._domainkey"} {
			if !strings.Contains(help, want) {
				t.Errorf("%d: help misses %q", bits, want)
			}
		}
		long := strings.Contains(help, "longer than 255")
		if long != (bits == 2048) {
			t.Errorf("%d: long bullet present: %v", bits, long)
		}
		for _, line := range strings.Split(help, "\n") {
			if strings.HasSuffix(line, " ") {
				t.Errorf("%d: trailing space in %q", bits, line)
			}
		}
		if !strings.HasSuffix(help, "\n") || strings.HasSuffix(help, "\n\n") {
			t.Errorf("%d: help must end with one newline", bits)
		}
	}
}

// TestFiles checks the names, order and modes of the output files.
func TestFiles(t *testing.T) {
	k := mustNew(t, "angels.you", 1024)
	want := []string{"angels.you.key", "angels.you.pub", "angels.you.dkim", "angels.you.helo", "angels.you.help"}
	files := k.Files()
	if len(files) != len(want) {
		t.Fatalf("%d files", len(files))
	}
	for i, f := range files {
		mode := os.FileMode(0644)
		if i == 0 {
			mode = 0600
		}
		if f.Name != want[i] || f.Mode != mode {
			t.Errorf("file %d: %s %v", i, f.Name, f.Mode)
		}
	}
}

// TestSave checks writing into a directory and the refusal to overwrite.
func TestSave(t *testing.T) {
	dir := t.TempDir()
	k := mustNew(t, "angels.you", 1024)
	if err := k.Save(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range k.Files() {
		path := filepath.Join(dir, f.Name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		if info.Mode().Perm() != f.Mode || !bytes.Equal(data, f.Data) {
			t.Errorf("%s: mode %v or content differs", f.Name, info.Mode().Perm())
		}
	}

	err := k.Save(dir)
	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), "angels.you.key") {
		t.Errorf("second save: %v", err)
	}
}

// TestSaveOneExisting checks that one existing file stops the whole save.
func TestSaveOneExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "angels.you.help")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	k := mustNew(t, "angels.you", 1024)
	if err := k.Save(dir); !errors.Is(err, fs.ErrExist) {
		t.Errorf("save: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	data, _ := os.ReadFile(path)
	if len(entries) != 1 || string(data) != "old" {
		t.Errorf("%d entries, content %q", len(entries), data)
	}
}
