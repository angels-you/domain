package keys

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// saveLoad saves the keys into a new directory and returns the directory and the loaded keys.
func saveLoad(t *testing.T, k *Keys) (string, *Keys) {
	t.Helper()
	dir := t.TempDir()
	if err := k.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir, k.Domain)
	if err != nil {
		t.Fatal(err)
	}
	return dir, got
}

// sameKeys fails the test if any exported field or the records differ.
func sameKeys(t *testing.T, got, want *Keys) {
	t.Helper()
	switch {
	case got.Domain != want.Domain, got.Selector != want.Selector, got.Created != want.Created,
		got.Helo != want.Helo, got.Bits != want.Bits, got.Report != want.Report, got.DKIM != want.DKIM:
		t.Errorf("fields differ:\n got %+v\nwant %+v", got, want)
	case !bytes.Equal(got.Private, want.Private), !bytes.Equal(got.Public, want.Public):
		t.Error("keys differ")
	case strings.Join(got.IPs, ",") != strings.Join(want.IPs, ","), len(got.IPs) != len(want.IPs):
		t.Errorf("ips %v, want %v", got.IPs, want.IPs)
	}
	sameRecords(t, got.Records(), want.Records())
}

// TestLoad checks that a saved file loads back equal.
func TestLoad(t *testing.T) {
	cases := []Options{
		{Bits: 1024},
		{Bits: 1024, IPs: []string{"203.0.113.5", "2001:DB8::1"}, Selector: "Mail", Report: "Reports@Other.org"},
	}
	for _, o := range cases {
		k := mustNew(t, "angels.you", o)
		_, got := saveLoad(t, k)
		sameKeys(t, got, k)
	}
}

// TestLoadCase checks that the domain is normalised before the file is read.
func TestLoadCase(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	dir, _ := saveLoad(t, k)
	got, err := Load(dir, "Angels.You.")
	if err != nil {
		t.Fatal(err)
	}
	sameKeys(t, got, k)
}

// TestLoadMissing checks that a missing file keeps fs.ErrNotExist reachable.
func TestLoadMissing(t *testing.T) {
	_, err := Load(t.TempDir(), "angels.you")
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "angels.you") {
		t.Errorf("err %v", err)
	}
}

// TestLoadInvalidDomain checks that an invalid domain is rejected.
func TestLoadInvalidDomain(t *testing.T) {
	if _, err := Load(t.TempDir(), "localhost"); err == nil {
		t.Error("expected error")
	}
}

// TestLoadGarbage checks that a file that is not YAML is rejected.
func TestLoadGarbage(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "angels.you"), []byte("domain: [unclosed\n\t- x: : :\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, "angels.you")
	if err == nil || !strings.Contains(err.Error(), "angels.you") {
		t.Errorf("err %v", err)
	}
}

// TestLoadMismatch checks that a file of another domain is rejected.
func TestLoadMismatch(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	dir, _ := saveLoad(t, k)
	if err := os.Rename(filepath.Join(dir, "angels.you"), filepath.Join(dir, "other.you")); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, "other.you")
	if err == nil || !strings.Contains(err.Error(), "other.you") {
		t.Errorf("err %v", err)
	}
}

// TestLoadInvalidFile checks that empty required fields and a bad public key are rejected.
func TestLoadInvalidFile(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	text := string(k.YAML())
	cases := []struct{ from, to string }{
		{"helo: mail.angels.you\n", "helo: \"\"\n"},
		{"  selector: \"" + k.Selector + "\"\n", "  selector: \"\"\n"},
		{"dns:\n", "dns: []\nold:\n"},
		{"-----BEGIN PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\n    AAAA"},
		{"  public_key: |\n", "  public_key: |\n    not a pem\n  x: |\n"},
	}
	for _, c := range cases {
		if !strings.Contains(text, c.from) {
			t.Fatalf("no %q in file", c.from)
		}
		dir := t.TempDir()
		data := strings.Replace(text, c.from, c.to, 1)
		if err := os.WriteFile(filepath.Join(dir, "angels.you"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir, "angels.you")
		if err == nil || !strings.Contains(err.Error(), "angels.you") {
			t.Errorf("%q: err %v", c.from, err)
		}
	}
}

// TestLoadEdited checks that an edited dns value is loaded as is.
func TestLoadEdited(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	dir := t.TempDir()
	data := strings.Replace(string(k.YAML()), `value: "v=spf1 mx a ~all"`, `value: "v=spf1 include:_spf.example.org -all"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "angels.you"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir, "angels.you")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range got.Records() {
		if r.Value == "v=spf1 include:_spf.example.org -all" {
			found = true
		}
	}
	if !found {
		t.Errorf("edited value not loaded: %+v", got.Records())
	}
}
