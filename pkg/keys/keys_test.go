package keys

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// selectorRe matches a YYYYMMDD selector.
var selectorRe = regexp.MustCompile(`^\d{8}$`)

// createdRe matches a YYYY-MM-DD date.
var createdRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// mustNew returns new keys or fails the test.
func mustNew(t *testing.T, domain string, o Options) *Keys {
	t.Helper()
	k, err := New(domain, o)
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

// block returns the de-indented block scalar that follows the header line.
func block(t *testing.T, lines []string, header string) string {
	t.Helper()
	var out string
	for i, line := range lines {
		if line != header {
			continue
		}
		for _, l := range lines[i+1:] {
			if !strings.HasPrefix(l, "    ") {
				break
			}
			out += strings.TrimPrefix(l, "    ") + "\n"
		}
		return out
	}
	t.Fatalf("no %q in yaml", header)
	return ""
}

// TestNew checks the generated key, its encodings and the derived fields.
func TestNew(t *testing.T) {
	for _, bits := range []int{1024, 2048, 4096} {
		k := mustNew(t, "angels.you", Options{Bits: bits})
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
	k1 := mustNew(t, "angels.you", Options{Bits: 1024})
	k2 := mustNew(t, "angels.you", Options{Bits: 1024})
	if bytes.Equal(k1.Private, k2.Private) {
		t.Error("random keys are equal")
	}
}

// TestNewBits checks that unsupported key sizes are rejected.
func TestNewBits(t *testing.T) {
	for _, bits := range []int{-1, 512, 3072} {
		if _, err := New("angels.you", Options{Bits: bits}); err == nil {
			t.Errorf("bits %d: expected error", bits)
		}
	}
}

// TestPunycodeTLD checks that an xn-- top-level label is accepted.
func TestPunycodeTLD(t *testing.T) {
	k := mustNew(t, "example.xn--p1ai", Options{Bits: 1024})
	if k.Domain != "example.xn--p1ai" {
		t.Errorf("domain %q", k.Domain)
	}
}

// TestNormalize checks the domain normalisation.
func TestNormalize(t *testing.T) {
	k := mustNew(t, "Angels.You.", Options{Bits: 1024})
	if k.Domain != "angels.you" || k.Helo != "mail.angels.you" {
		t.Errorf("domain %q, helo %q", k.Domain, k.Helo)
	}
}

// TestInvalidDomain checks that invalid domains are rejected.
func TestInvalidDomain(t *testing.T) {
	bad := []string{
		"", "localhost", "a/b.com", "../x.com", "-a.com", "a-.com", "a..com",
		"exa mple.com", strings.Repeat("a", 64) + ".com",
		"1.2", "1.e3", "example.c0m", "example.xn--",
	}
	for _, domain := range bad {
		if _, err := New(domain, Options{Bits: 1024}); err == nil {
			t.Errorf("%q: expected error", domain)
		}
	}
}

// TestYAML checks the layout and the content of the output file.
func TestYAML(t *testing.T) {
	for _, bits := range []int{1024, 2048} {
		k := mustNew(t, "angels.you", Options{Bits: bits})
		text := string(k.YAML())

		head := "# Mail setup for angels.you. The setup guide is at the end of this file.\n\ndomain: angels.you\nhelo: mail.angels.you\ncreated: \"" + k.Created + "\"\n\ndkim:\n  selector: \"" + k.Selector + "\"\n  bits: " + strconv.Itoa(bits) + "\n\n  public_key: |\n"
		if !strings.HasPrefix(text, head) {
			t.Errorf("%d: bad head %q", bits, text)
		}
		if strings.Contains(text, "\t") {
			t.Errorf("%d: tab in yaml", bits)
		}
		if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
			t.Errorf("%d: yaml must end with one newline", bits)
		}
		lines := strings.Split(text, "\n")
		for _, line := range lines {
			if strings.HasSuffix(line, " ") {
				t.Errorf("%d: trailing space in %q", bits, line)
			}
		}

		if got := block(t, lines, "  public_key: |"); got != string(k.Public) {
			t.Errorf("%d: public key %q", bits, got)
		}
		if got := block(t, lines, "  private_key: |"); got != string(k.Private) {
			t.Errorf("%d: private key %q", bits, got)
		}

		dns, guide, _ := strings.Cut(text[strings.Index(text, "\ndns:\n")+1:], "\n#")
		guide = "#" + guide
		want := "dns:\n"
		for _, r := range k.Records() {
			want += "  - type: " + r.Type + "\n    name: \"" + r.Name + "\"\n    value: \"" + r.Value + "\"\n"
		}
		if dns != want {
			t.Errorf("%d: dns section %q, want %q", bits, dns, want)
		}
		if strings.Contains(text, "# DNS records.") || strings.Contains(text, "# Reverse DNS (PTR) is set") {
			t.Errorf("%d: old comment above dns", bits)
		}

		var plain strings.Builder
		for _, line := range strings.Split(strings.TrimSuffix(guide, "\n"), "\n") {
			switch {
			case line == "#":
				plain.WriteString("\n")
			case strings.HasPrefix(line, "# "):
				plain.WriteString(strings.TrimPrefix(line, "# ") + "\n")
			default:
				t.Errorf("%d: guide line %q is not a comment", bits, line)
			}
		}
		if plain.String() != string(k.Help()) {
			t.Errorf("%d: uncommented guide differs from Help", bits)
		}
		if !strings.Contains(dns, "    value: \""+k.DKIM+"\"\n") {
			t.Errorf("%d: DKIM value is not on one line", bits)
		}
	}
}

// TestHelp checks the setup guide.
func TestHelp(t *testing.T) {
	for _, bits := range []int{1024, 2048} {
		k := mustNew(t, "angels.you", Options{Bits: bits})
		text := string(k.Help())

		want := []string{
			k.Selector + "._domainkey.",
			fmt.Sprintf("RSA %d", bits),
			"mail.angels.you",
			"from the directory of this file:\n\n  domain -check <domain>\n\n  Or one by one:\n\n  dig +short A mail.angels.you\n",
			"dig +short MX angels.you\n",
			"dig +short TXT angels.you\n",
			"dig +short TXT " + k.Selector + "._domainkey.angels.you\n",
			"dig +short TXT _dmarc.angels.you\n",
			"dig +short TXT _smtp._tls.angels.you\n",
			"dig +short -x SERVER_IP\n",
			"Replace SERVER_IP with the public IP address",
			"The last command must print mail.angels.you.",
			"TLSRPT  where other servers send reports about TLS problems when delivering to angels.you; reports go to postmaster@angels.you",
			"Every generated key is random. By default the selector is the generation",
		}
		for _, s := range want {
			if !strings.Contains(text, s) {
				t.Errorf("%d: no %q in help", bits, s)
			}
		}
		for _, s := range []string{"The selector is the date", "AAAA", "_report._dmarc", "The -x commands"} {
			if strings.Contains(text, s) {
				t.Errorf("%d: unexpected %q in help", bits, s)
			}
		}
		if got := strings.Contains(text, "longer than 255 characters"); got != (bits == 2048) {
			t.Errorf("%d: long bullet present %v", bits, got)
		}
		if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
			t.Errorf("%d: help must end with one newline", bits)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.HasSuffix(line, " ") {
				t.Errorf("%d: trailing space in %q", bits, line)
			}
			if strings.HasPrefix(line, "#") {
				t.Errorf("%d: comment mark in %q", bits, line)
			}
		}
	}
}

// TestRecords checks the DNS records and their order without addresses.
func TestRecords(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	want := []Record{
		{Type: "A", Name: "mail", Value: "SERVER_IP"},
		{Type: "MX", Name: "@", Value: "10 mail.angels.you."},
		{Type: "TXT", Name: "@", Value: "v=spf1 mx a ~all"},
		{Type: "TXT", Name: "mail", Value: "v=spf1 a -all"},
		{Type: "TXT", Name: k.Selector + "._domainkey", Value: k.DKIM},
		{Type: "TXT", Name: "_dmarc", Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@angels.you"},
		{Type: "TXT", Name: "_smtp._tls", Value: "v=TLSRPTv1; rua=mailto:postmaster@angels.you"},
	}
	sameRecords(t, k.Records(), want)
}

// TestRecordsIPs checks the order of the address records for IPv4, IPv6 and both.
func TestRecordsIPs(t *testing.T) {
	cases := []struct {
		ips  []string
		head []Record
	}{
		{
			ips:  []string{"203.0.113.5"},
			head: []Record{{Type: "A", Name: "mail", Value: "203.0.113.5"}},
		},
		{
			ips: []string{"2001:DB8::1", "203.0.113.5", "203.0.113.6"},
			head: []Record{
				{Type: "A", Name: "mail", Value: "203.0.113.5"},
				{Type: "A", Name: "mail", Value: "203.0.113.6"},
				{Type: "AAAA", Name: "mail", Value: "2001:db8::1"},
			},
		},
		{
			ips:  []string{"2001:db8::1"},
			head: []Record{{Type: "AAAA", Name: "mail", Value: "2001:db8::1"}},
		},
	}
	for _, c := range cases {
		k := mustNew(t, "angels.you", Options{Bits: 1024, IPs: c.ips})
		want := append([]Record{}, c.head...)
		want = append(want,
			Record{Type: "MX", Name: "@", Value: "10 mail.angels.you."},
			Record{Type: "TXT", Name: "@", Value: "v=spf1 mx a ~all"},
			Record{Type: "TXT", Name: "mail", Value: "v=spf1 a -all"},
			Record{Type: "TXT", Name: k.Selector + "._domainkey", Value: k.DKIM},
			Record{Type: "TXT", Name: "_dmarc", Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@angels.you"},
			Record{Type: "TXT", Name: "_smtp._tls", Value: "v=TLSRPTv1; rua=mailto:postmaster@angels.you"},
		)
		sameRecords(t, k.Records(), want)
	}
}

// sameRecords fails the test if the records differ from the wanted ones.
func sameRecords(t *testing.T, got, want []Record) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d records, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestDefaultBits checks that zero bits mean 2048.
func TestDefaultBits(t *testing.T) {
	k := mustNew(t, "angels.you", Options{})
	if k.Bits != 2048 || parsePrivate(t, k.Private).N.BitLen() != 2048 {
		t.Errorf("bits %d", k.Bits)
	}
}

// TestCreated checks the generation date and its link to the default selector.
func TestCreated(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	if !createdRe.MatchString(k.Created) {
		t.Fatalf("created %q", k.Created)
	}
	if k.Selector != strings.ReplaceAll(k.Created, "-", "") {
		t.Errorf("selector %q, created %q", k.Selector, k.Created)
	}
	if !strings.Contains(string(k.YAML()), "helo: mail.angels.you\ncreated: \""+k.Created+"\"\n") {
		t.Error("created is not right after helo")
	}

	k = mustNew(t, "angels.you", Options{Bits: 1024, Selector: "mail"})
	if !createdRe.MatchString(k.Created) {
		t.Errorf("created %q", k.Created)
	}
}

// TestSelector checks a custom selector in the record, the file and the guide.
func TestSelector(t *testing.T) {
	for _, in := range []string{"mail", "MAIL"} {
		k := mustNew(t, "angels.you", Options{Bits: 1024, Selector: in})
		if k.Selector != "mail" {
			t.Fatalf("%q: selector %q", in, k.Selector)
		}
		found := false
		for _, r := range k.Records() {
			found = found || r.Name == "mail._domainkey"
		}
		text := string(k.YAML())
		if !found || !strings.Contains(text, "selector: \"mail\"\n") || !strings.Contains(string(k.Help()), "DKIM selector   mail (s=)") {
			t.Errorf("%q: selector is not used (record %v)", in, found)
		}
		if !strings.Contains(string(k.Help()), "dig +short TXT mail._domainkey.angels.you\n") {
			t.Errorf("%q: no dig line", in)
		}
	}
}

// TestInvalidSelector checks that invalid selectors are rejected.
func TestInvalidSelector(t *testing.T) {
	for _, sel := range []string{"a_b", "-a", "a.b", "a b", strings.Repeat("a", 64)} {
		_, err := New("angels.you", Options{Bits: 1024, Selector: sel})
		if err == nil || !strings.Contains(err.Error(), "invalid selector") {
			t.Errorf("%q: err %v", sel, err)
		}
	}
}

// TestIPs checks the addresses in the file and the guide for no, IPv4 and mixed addresses.
func TestIPs(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	text := string(k.YAML())
	help := string(k.Help())
	if len(k.IPs) != 0 || strings.Contains(text, "\nip:") || !strings.Contains(text, "created: \""+k.Created+"\"\n\ndkim:") {
		t.Errorf("no ips: ip key present or bad layout")
	}
	if !strings.Contains(text, "value: \"SERVER_IP\"") || !strings.Contains(help, "SERVER_IP -> mail.angels.you") {
		t.Error("no ips: SERVER_IP is missing")
	}

	k = mustNew(t, "angels.you", Options{Bits: 1024, IPs: []string{"203.0.113.5"}})
	text = string(k.YAML())
	help = string(k.Help())
	if !strings.Contains(text, "created: \""+k.Created+"\"\nip:\n  - \"203.0.113.5\"\n\ndkim:") {
		t.Errorf("ipv4: bad ip list in %q", text[:200])
	}
	if strings.Contains(text, "SERVER_IP") {
		t.Error("ipv4: SERVER_IP in file")
	}
	for _, s := range []string{"203.0.113.5 -> mail.angels.you\n", "dig +short -x 203.0.113.5\n", "The last command must print mail.angels.you."} {
		if !strings.Contains(help, s) {
			t.Errorf("ipv4: no %q in help", s)
		}
	}
	if strings.Contains(help, "AAAA") {
		t.Error("ipv4: AAAA in help")
	}

	k = mustNew(t, "angels.you", Options{Bits: 1024, IPs: []string{"203.0.113.5", "2001:DB8::1"}})
	text = string(k.YAML())
	help = string(k.Help())
	if !strings.Contains(text, "ip:\n  - \"203.0.113.5\"\n  - \"2001:db8::1\"\n\ndkim:") || strings.Contains(text, "SERVER_IP") {
		t.Error("mixed: bad ip list")
	}
	for _, s := range []string{
		"dig +short AAAA mail.angels.you\n",
		"dig +short -x 203.0.113.5\n",
		"dig +short -x 2001:db8::1\n",
		"AAAA    IPv6 address of the mail server mail.angels.you\n",
		"The -x commands must print mail.angels.you.",
		"  2001:db8::1 -> mail.angels.you\n",
	} {
		if !strings.Contains(help, s) {
			t.Errorf("mixed: no %q in help", s)
		}
	}
}

// TestInvalidIPs checks that invalid addresses are rejected.
func TestInvalidIPs(t *testing.T) {
	for _, ip := range []string{"1.2.3", "abc", "fe80::1%eth0", ""} {
		if _, err := New("angels.you", Options{Bits: 1024, IPs: []string{"203.0.113.5", ip}}); err == nil {
			t.Errorf("%q: expected error", ip)
		}
	}
}

// TestReport checks the default and a custom report address in the records and the guide.
func TestReport(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	help := string(k.Help())
	if k.Report != "postmaster@angels.you" || strings.Contains(help, "_report._dmarc") {
		t.Errorf("default report %q", k.Report)
	}
	got := k.Records()
	if len(got) != 7 || !strings.HasSuffix(got[5].Value, "rua=mailto:postmaster@angels.you") || got[6].Value != "v=TLSRPTv1; rua=mailto:postmaster@angels.you" {
		t.Errorf("default records %+v", got)
	}

	k = mustNew(t, "angels.you", Options{Bits: 1024, Report: "Reports@Other.org"})
	help = string(k.Help())
	got = k.Records()
	if k.Report != "reports@other.org" || len(got) != 7 {
		t.Fatalf("report %q, %d records", k.Report, len(got))
	}
	if !strings.HasSuffix(got[5].Value, "rua=mailto:reports@other.org") || got[6].Value != "v=TLSRPTv1; rua=mailto:reports@other.org" {
		t.Errorf("records %+v", got)
	}
	for _, s := range []string{
		"- Reports go to another domain. other.org must publish the TXT record\n    angels.you._report._dmarc.other.org with the value v=DMARC1,\n    otherwise receivers do not send DMARC reports.\n",
		"reports go to reports@other.org\n",
	} {
		if !strings.Contains(help, s) {
			t.Errorf("no %q in help", s)
		}
	}

	k = mustNew(t, "angels.you", Options{Bits: 1024, Report: "dmarc@angels.you"})
	if strings.Contains(string(k.Help()), "_report._dmarc") {
		t.Error("same domain report has the bullet")
	}
}

// TestInvalidReport checks that invalid report addresses are rejected.
func TestInvalidReport(t *testing.T) {
	for _, r := range []string{"a", "a@", "@b.com", "a@b", "a b@c.com", "a@b@c.com"} {
		_, err := New("angels.you", Options{Bits: 1024, Report: r})
		if err == nil || !strings.Contains(err.Error(), "invalid report address") {
			t.Errorf("%q: err %v", r, err)
		}
	}
}

// TestSave checks writing into a directory and the refusal to overwrite.
func TestSave(t *testing.T) {
	dir := t.TempDir()
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	if err := k.Save(dir); err != nil {
		t.Fatal(err)
	}
	if k.File() != "angels.you" {
		t.Errorf("file name %q", k.File())
	}
	entries, _ := os.ReadDir(dir)
	path := filepath.Join(dir, k.File())
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if len(entries) != 1 || info.Mode().Perm() != 0600 || !bytes.Equal(data, k.YAML()) {
		t.Errorf("%d entries, mode %v or content differs", len(entries), info.Mode().Perm())
	}

	err = k.Save(dir)
	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), "angels.you") {
		t.Errorf("second save: %v", err)
	}
}

// TestSaveExisting checks that an existing file is left untouched.
func TestSaveExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "angels.you")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	k := mustNew(t, "angels.you", Options{Bits: 1024})
	if err := k.Save(dir); !errors.Is(err, fs.ErrExist) {
		t.Errorf("save: %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "old" {
		t.Errorf("content %q", data)
	}
}
