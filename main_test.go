package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/monopolly/smtp/domain/pkg/keys"
)

// runApp runs the command and returns its stdout and error.
func runApp(args ...string) (string, error) {
	var out, errOut bytes.Buffer
	err := New(&out, &errOut).Run(args)
	return out.String(), err
}

// expectPanic fails the test if the deferred function did not panic.
func expectPanic(t *testing.T) {
	if recover() == nil {
		t.Error("expected panic")
	}
}

// runExpectPanic runs the command and requires it to panic.
func runExpectPanic(t *testing.T, args ...string) {
	defer expectPanic(t)
	runApp(args...)
}

// dirNames returns the file names in the current directory.
func dirNames(t *testing.T) []string {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// readDomain returns the text of angels.you in the current directory.
func readDomain(t *testing.T) string {
	data, err := os.ReadFile("angels.you")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// keyBits returns the size of the private key in angels.you in the current directory.
func keyBits(t *testing.T) int {
	data, err := os.ReadFile("angels.you")
	if err != nil {
		t.Fatal(err)
	}
	var pemText string
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case line == "  private_key: |":
			in = true
		case in && strings.HasPrefix(line, "    "):
			pemText += strings.TrimPrefix(line, "    ") + "\n"
		case in:
			in = false
		}
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatal("no PEM in private_key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key.N.BitLen()
}

// TestSizes checks the key size flags, before and after the domain.
func TestSizes(t *testing.T) {
	cases := []struct {
		args []string
		bits int
	}{
		{args: []string{"angels.you"}, bits: 2048},
		{args: []string{"-1", "angels.you"}, bits: 1024},
		{args: []string{"-2", "angels.you"}, bits: 2048},
		{args: []string{"angels.you", "-2"}, bits: 2048},
		{args: []string{"-4", "angels.you"}, bits: 4096},
	}
	for _, c := range cases {
		t.Chdir(t.TempDir())
		if _, err := runApp(c.args...); err != nil {
			t.Fatal(err)
		}
		if got := keyBits(t); got != c.bits {
			t.Errorf("%q: %d bits, want %d", c.args, got, c.bits)
		}
	}
}

// TestRejected checks that invalid arguments are rejected without writing files.
func TestRejected(t *testing.T) {
	bad := [][]string{
		{"-2"},
		{"-1", "-2", "angels.you"},
		{"-ip", "1.2.3", "angels.you"},
		{"-ip", "abc", "angels.you"},
		{"-ip", "203.0.113.5,fe80::1%eth0", "angels.you"},
		{"-s", "a_b", "angels.you"},
		{"-s", "a.b", "angels.you"},
		{"angels.you", "-dm", "a@b"},
		{"-dm", "a b@c.com", "angels.you"},
		{"-u", "angels.you"},
		{"a.com", "b.com"},
		{"localhost"},
		{"a/b.com"},
		{"../x.com"},
		{strings.Repeat("a", 64) + ".com"},
	}
	for _, args := range bad {
		t.Chdir(t.TempDir())
		if _, err := runApp(args...); err == nil {
			t.Errorf("%q: expected error", args)
		}
		if names := dirNames(t); len(names) != 0 {
			t.Errorf("%q: files written: %v", args, names)
		}
	}
}

// TestExistingFilePanics checks that an existing output file causes a panic and no writes.
func TestExistingFilePanics(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("angels.you", []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	runExpectPanic(t, "angels.you")

	names := dirNames(t)
	data, _ := os.ReadFile("angels.you")
	if len(names) != 1 || string(data) != "old" {
		t.Errorf("files after panic: %v, content %q", names, data)
	}
}

// TestUsage checks that no arguments and -h print the usage to stdout, write nothing and return flag.ErrHelp.
func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"-h"}} {
		t.Chdir(t.TempDir())
		var out, errOut bytes.Buffer
		err := New(&out, &errOut).Run(args)
		if !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%q: err %v", args, err)
		}
		if out.String() != usageText || !strings.HasPrefix(out.String(), "usage: domain [-1|-2|-4] [-ip addr] [-s selector] [-dm addr] <domain>\n") {
			t.Errorf("%q: stdout %q", args, out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%q: stderr %q", args, errOut.String())
		}
		if names := dirNames(t); len(names) != 0 {
			t.Errorf("%q: files written: %v", args, names)
		}
	}
}

// TestNoDomain checks that flags without a domain are an error, not the help.
func TestNoDomain(t *testing.T) {
	t.Chdir(t.TempDir())
	_, err := runApp("-2")
	if err == nil || errors.Is(err, flag.ErrHelp) || err.Error() != "domain is required" {
		t.Errorf("err %v", err)
	}
}

// TestOptions checks that -ip, -s and -dm reach the file, before and after the domain.
func TestOptions(t *testing.T) {
	cases := [][]string{
		{"-1", "-ip", "203.0.113.5,2001:DB8::1", "-s", "Mail", "-dm", "Reports@Other.org", "angels.you"},
		{"angels.you", "-1", "-ip", "203.0.113.5,2001:DB8::1", "-s", "Mail", "-dm", "Reports@Other.org"},
	}
	for _, args := range cases {
		t.Chdir(t.TempDir())
		if _, err := runApp(args...); err != nil {
			t.Fatal(err)
		}
		text := readDomain(t)
		want := []string{
			"ip:\n  - \"203.0.113.5\"\n  - \"2001:db8::1\"\n",
			"selector: \"mail\"\n",
			"name: \"mail._domainkey\"\n",
			"rua=mailto:reports@other.org\"\n",
			"angels.you._report._dmarc.other.org",
		}
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%q: no %q in file", args, w)
			}
		}
		if strings.Contains(text, "SERVER_IP") {
			t.Errorf("%q: SERVER_IP in file", args)
		}
	}
}

// TestStdout checks that stdout is exactly the output file name.
func TestStdout(t *testing.T) {
	t.Chdir(t.TempDir())
	out, err := runApp("angels.you")
	if err != nil {
		t.Fatal(err)
	}
	if out != "angels.you\n" {
		t.Errorf("stdout %q", out)
	}
	if names := dirNames(t); len(names) != 1 || names[0] != "angels.you" {
		t.Errorf("files: %v", names)
	}
}

// fakeResolver answers from maps; a missing key is a not found error.
type fakeResolver struct {
	hosts map[string][]string
	mx    map[string][]string
	txt   map[string][]string
	addrs map[string][]string
}

// get returns the values of the key or a not found error.
func (f *fakeResolver) get(m map[string][]string, key string) ([]string, error) {
	v, ok := m[key]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: key, IsNotFound: true}
	}
	return v, nil
}

// LookupHost returns the addresses of the host.
func (f *fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return f.get(f.hosts, host)
}

// LookupMX returns the MX records of the name.
func (f *fakeResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	hosts, err := f.get(f.mx, name)
	var out []*net.MX
	for _, h := range hosts {
		out = append(out, &net.MX{Host: h, Pref: 10})
	}
	return out, err
}

// LookupTXT returns the TXT records of the name.
func (f *fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f.get(f.txt, name)
}

// LookupAddr returns the names of the address.
func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return f.get(f.addrs, addr)
}

// publish fills the fake with the records of angels.you in the current directory.
func (f *fakeResolver) publish(t *testing.T) {
	k, err := keys.Load(".", "angels.you")
	if err != nil {
		t.Fatal(err)
	}
	f.hosts = map[string][]string{}
	f.mx = map[string][]string{}
	f.txt = map[string][]string{}
	f.addrs = map[string][]string{}
	for _, rec := range k.Records() {
		name := rec.Name + ".angels.you"
		if rec.Name == "@" {
			name = "angels.you"
		}
		switch rec.Type {
		case "A", "AAAA":
			f.hosts[name] = append(f.hosts[name], rec.Value)
		case "MX":
			f.mx[name] = append(f.mx[name], strings.Fields(rec.Value)[1])
		case "TXT":
			f.txt[name] = append(f.txt[name], rec.Value)
		}
	}
	for _, ip := range f.hosts[k.Helo] {
		f.addrs[ip] = []string{k.Helo + "."}
	}
}

// runCheck runs the command with the fake resolver and returns its stdout and error.
func runCheck(f *fakeResolver, args ...string) (string, error) {
	var out, errOut bytes.Buffer
	a := New(&out, &errOut)
	a.resolver = f
	err := a.Run(args)
	return out.String(), err
}

// TestCheck checks the lines and the summary of a correct setup.
func TestCheck(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := runApp("-1", "-ip", "203.0.113.5", "angels.you"); err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{}
	f.publish(t)
	out, err := runCheck(f, "-check", "angels.you")
	if err != nil {
		t.Fatal(err, out)
	}
	for _, w := range []string{
		"ok    A     mail.angels.you: 203.0.113.5\n",
		"ok    MX    angels.you: mail.angels.you\n",
		"ok    PTR   203.0.113.5: mail.angels.you\n",
		"\nall 8 checks passed\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in %q", w, out)
		}
	}
	if strings.Count(out, "\n") != 10 {
		t.Errorf("lines: %q", out)
	}
}

// TestCheckWarning checks that a warning counts as passed and is reported in the summary.
func TestCheckWarning(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := runApp("-1", "-ip", "203.0.113.5", "angels.you"); err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{}
	f.publish(t)
	f.txt["_dmarc.angels.you"] = []string{"v=DMARC1; p=reject"}
	out, err := runCheck(f, "-check", "angels.you")
	if err != nil || !strings.Contains(out, "warn  TXT   _dmarc.angels.you: differs") || !strings.HasSuffix(out, "\nall 8 checks passed, 1 warnings\n") {
		t.Errorf("err %v, out %q", err, out)
	}
}

// TestCheckFailed checks that failures return an error and the lines are still printed.
func TestCheckFailed(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := runApp("-1", "-ip", "203.0.113.5", "angels.you"); err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{}
	f.publish(t)
	delete(f.mx, "angels.you")
	delete(f.addrs, "203.0.113.5")
	out, err := runCheck(f, "-check", "angels.you")
	if err == nil || err.Error() != "2 of 8 checks failed" {
		t.Errorf("err %v", err)
	}
	if !strings.Contains(out, "fail  MX    angels.you: not found\n") || !strings.Contains(out, "ok    A     mail.angels.you") || strings.Contains(out, "passed") {
		t.Errorf("out %q", out)
	}
}

// TestCheckFlags checks that -check cannot be combined with other flags.
func TestCheckFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := runApp("-1", "angels.you"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-check", "-2", "angels.you"},
		{"-check", "-1", "angels.you"},
		{"-check", "-4", "angels.you"},
		{"-check", "-ip", "203.0.113.5", "angels.you"},
		{"-check", "-s", "mail", "angels.you"},
		{"angels.you", "-check", "-dm", "a@b.com"},
	} {
		f := &fakeResolver{}
		f.publish(t)
		out, err := runCheck(f, args...)
		if err == nil || err.Error() != "-check cannot be combined with other flags" || out != "" {
			t.Errorf("%q: err %v, out %q", args, err, out)
		}
	}
}

// TestCheckMissing checks that a missing file is an error and nothing is printed.
func TestCheckMissing(t *testing.T) {
	t.Chdir(t.TempDir())
	out, err := runCheck(&fakeResolver{}, "-check", "angels.you")
	if !errors.Is(err, fs.ErrNotExist) || out != "" {
		t.Errorf("err %v, out %q", err, out)
	}
	if names := dirNames(t); len(names) != 0 {
		t.Errorf("files written: %v", names)
	}
}

// TestUsageCheck checks that the usage describes -check.
func TestUsageCheck(t *testing.T) {
	for _, s := range []string{
		"usage: domain [-1|-2|-4] [-ip addr] [-s selector] [-dm addr] <domain>\n       domain -check <domain>\n",
		"  -check       check the published DNS records against the file of the domain\n  -h           this help\n",
		"  domain -check example.com\n",
	} {
		if !strings.Contains(usageText, s) {
			t.Errorf("no %q in usage", s)
		}
	}
}
