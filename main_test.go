package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
)

// suffixes are the extensions of the five output files.
var suffixes = []string{".key", ".pub", ".dkim", ".helo", ".help"}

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

// keyBits returns the size of the angels.you.key private key in the current directory.
func keyBits(t *testing.T) int {
	data, err := os.ReadFile("angels.you.key")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM in key file")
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
		{args: []string{"angels.you"}, bits: 1024},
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
		nil,
		{"-1", "-2", "angels.you"},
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
	if err := os.WriteFile("angels.you.help", []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	runExpectPanic(t, "angels.you")

	names := dirNames(t)
	data, _ := os.ReadFile("angels.you.help")
	if len(names) != 1 || string(data) != "old" {
		t.Errorf("files after panic: %v, content %q", names, data)
	}
}

// TestHelp checks that -h prints the usage and returns flag.ErrHelp.
func TestHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	err := New(&out, &errOut).Run([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(errOut.String(), "usage: domain [-1|-2|-4] <domain>") {
		t.Errorf("err %v, stderr %q", err, errOut.String())
	}
}

// TestStdout checks that stdout lists the five files and the next line.
func TestStdout(t *testing.T) {
	t.Chdir(t.TempDir())
	out, err := runApp("angels.you")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range suffixes {
		if !strings.Contains(out, "angels.you"+s+"\n") {
			t.Errorf("stdout misses angels.you%s", s)
		}
	}
	if !strings.HasSuffix(out, "next: read angels.you.help\n") {
		t.Errorf("stdout %q", out)
	}
}
