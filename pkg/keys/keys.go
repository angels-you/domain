// Package keys generates a DKIM key and the DNS records of a mail domain and saves them as one YAML file.
package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// labelRe matches one valid domain label.
var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// tldRe matches a top-level label: letters only or an xn-- punycode label.
var tldRe = regexp.MustCompile(`^([a-z]+|xn--[a-z0-9-]+)$`)

// localRe matches the local part of the report address.
var localRe = regexp.MustCompile(`^[a-z0-9._%+-]+$`)

// Options are the optional settings of New.
type Options struct {
	Bits     int      // RSA key size: 1024, 2048 or 4096; 0 means 2048
	Selector string   // DKIM selector; empty means the generation date, YYYYMMDD
	IPs      []string // addresses of the mail server, IPv4 or IPv6; empty leaves the SERVER_IP placeholder
	Report   string   // address for DMARC and TLS reports; empty means postmaster@<domain>
}

// Keys is the DKIM key pair of a mail domain with everything needed to set up its DNS.
type Keys struct {
	Domain   string   // normalised domain
	Selector string   // DKIM selector: given or the generation date, YYYYMMDD
	Created  string   // generation date, YYYY-MM-DD, local time
	Helo     string   // HELO name: mail.<domain>
	Bits     int      // RSA key size
	IPs      []string // normalised addresses of the mail server; empty if not given
	Report   string   // address for DMARC and TLS reports
	Private  []byte   // private key, PEM (PKCS#1, "RSA PRIVATE KEY")
	Public   []byte   // public key, PEM (PKIX, "PUBLIC KEY")
	DKIM     string   // DKIM TXT record value, unquoted: v=DKIM1; k=rsa; p=...

	records []Record // DNS records, built once in New
}

// New returns a random DKIM key for the domain; all options are validated before the key is generated.
func New(domain string, o Options) (*Keys, error) {
	a := &Keys{}
	now := time.Now()
	name, err := a.normalize(domain)
	if err != nil {
		return nil, err
	}
	a.Domain = name
	a.Helo = "mail." + name
	a.Created = now.Format("2006-01-02")

	switch o.Bits {
	case 0:
		a.Bits = 2048
	case 1024, 2048, 4096:
		a.Bits = o.Bits
	default:
		return nil, fmt.Errorf("unsupported key size %d: use 1024, 2048 or 4096", o.Bits)
	}
	if err := a.setSelector(o.Selector, now); err != nil {
		return nil, err
	}
	if err := a.setIPs(o.IPs); err != nil {
		return nil, err
	}
	if err := a.setReport(o.Report); err != nil {
		return nil, err
	}

	if err := a.generate(); err != nil {
		return nil, err
	}
	a.records = a.build()
	return a, nil
}

// Save writes the YAML file into dir with mode 0600. If it exists it writes nothing
// and returns an error wrapping fs.ErrExist.
func (a *Keys) Save(dir string) error {
	name := a.File()
	_, err := os.Lstat(filepath.Join(dir, name))
	switch {
	case err == nil:
		return fmt.Errorf("%s already exists, nothing was written: %w", name, fs.ErrExist)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return a.write(dir, name, a.YAML())
}

// generate creates the RSA key pair and fills Private, Public and DKIM.
func (a *Keys) generate() error {
	key, err := rsa.GenerateKey(rand.Reader, a.Bits)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return fmt.Errorf("encode public key: %w", err)
	}

	a.Private = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	a.Public = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	a.DKIM = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	return nil
}

// setSelector sets the given selector, or the generation date if it is empty.
func (a *Keys) setSelector(selector string, now time.Time) error {
	if selector == "" {
		a.Selector = now.Format("20060102")
		return nil
	}
	selector = strings.ToLower(selector)
	if !labelRe.MatchString(selector) {
		return fmt.Errorf("invalid selector %q", selector)
	}
	a.Selector = selector
	return nil
}

// setIPs validates and normalises the addresses of the mail server.
func (a *Keys) setIPs(ips []string) error {
	for _, s := range ips {
		ip, err := netip.ParseAddr(s)
		switch {
		case err != nil:
			return fmt.Errorf("invalid IP address %q: %w", s, err)
		case ip.Zone() != "":
			return fmt.Errorf("invalid IP address %q: zone is not allowed", s)
		}
		a.IPs = append(a.IPs, ip.String())
	}
	return nil
}

// setReport validates the report address or sets the default one.
func (a *Keys) setReport(report string) error {
	if report == "" {
		a.Report = "postmaster@" + a.Domain
		return nil
	}
	report = strings.ToLower(report)
	local, host, ok := strings.Cut(report, "@")
	switch {
	case !ok || strings.Contains(host, "@"):
		return fmt.Errorf("invalid report address %q: exactly one @ is required", report)
	case !localRe.MatchString(local):
		return fmt.Errorf("invalid report address %q: bad local part", report)
	}
	host, err := a.normalize(host)
	if err != nil {
		return fmt.Errorf("invalid report address %q: %w", report, err)
	}
	a.Report = local + "@" + host
	return nil
}

// normalize lower-cases the domain, trims one trailing dot and validates it.
func (a *Keys) normalize(name string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(name), ".")
	labels := strings.Split(domain, ".")
	switch {
	case len(domain) > 253:
		return "", fmt.Errorf("invalid domain %q: longer than 253 characters", name)
	case len(labels) < 2:
		return "", fmt.Errorf("invalid domain %q: at least two labels are required", name)
	}
	for _, label := range labels {
		if !labelRe.MatchString(label) {
			return "", fmt.Errorf("invalid domain %q: bad label %q", name, label)
		}
	}
	if tld := labels[len(labels)-1]; !tldRe.MatchString(tld) {
		return "", fmt.Errorf("invalid domain %q: top-level label %q must be letters only or xn--", name, tld)
	}
	return domain, nil
}

// write creates one private (0600) file in dir and fails if it already exists.
func (a *Keys) write(dir, name string, data []byte) error {
	out, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
