// Package keys generates DKIM keys and DNS setup files for a mail domain.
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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// labelRe matches one valid domain label.
var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Keys is the DKIM key pair of a mail domain with everything needed to set up its DNS.
type Keys struct {
	Domain   string // normalised domain
	Selector string // DKIM selector: the generation date, YYYYMMDD
	Helo     string // HELO name: mail.<domain>
	Bits     int    // RSA key size
	Private  []byte // private key, PEM (PKCS#1, "RSA PRIVATE KEY")
	Public   []byte // public key, PEM (PKIX, "PUBLIC KEY")
	DKIM     string // DKIM TXT record value, unquoted: v=DKIM1; k=rsa; p=...
}

// File is one output file.
type File struct {
	Name string
	Data []byte
	Mode os.FileMode
}

// New returns a random DKIM key of 1024, 2048 or 4096 bits for the domain.
func New(domain string, bits int) (*Keys, error) {
	a := &Keys{}
	name, err := a.normalize(domain)
	if err != nil {
		return nil, err
	}
	switch bits {
	case 1024, 2048, 4096:
	default:
		return nil, fmt.Errorf("unsupported key size %d: use 1024, 2048 or 4096", bits)
	}

	a.Domain = name
	a.Selector = time.Now().Format("20060102")
	a.Helo = "mail." + name
	a.Bits = bits
	if err := a.generate(); err != nil {
		return nil, err
	}
	return a, nil
}

// Files returns the five output files: key, pub, dkim, helo and help.
func (a *Keys) Files() []File {
	return []File{
		{Name: a.Domain + ".key", Data: a.Private, Mode: 0600},
		{Name: a.Domain + ".pub", Data: a.Public, Mode: 0644},
		{Name: a.Domain + ".dkim", Data: a.Zone(), Mode: 0644},
		{Name: a.Domain + ".helo", Data: []byte(a.Helo + "\n"), Mode: 0644},
		{Name: a.Domain + ".help", Data: a.Help(), Mode: 0644},
	}
}

// Save writes the five files into dir. If any of them exists it writes nothing
// and returns an error wrapping fs.ErrExist.
func (a *Keys) Save(dir string) error {
	files := a.Files()
	for _, f := range files {
		_, err := os.Lstat(filepath.Join(dir, f.Name))
		switch {
		case err == nil:
			return fmt.Errorf("%s already exists, nothing was written: %w", f.Name, fs.ErrExist)
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
	}
	for _, f := range files {
		if err := a.write(dir, f); err != nil {
			return err
		}
	}
	return nil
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
	return domain, nil
}

// write creates one file in dir and fails if it already exists.
func (a *Keys) write(dir string, f File) error {
	out, err := os.OpenFile(filepath.Join(dir, f.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.Mode)
	if err != nil {
		return err
	}
	if _, err := out.Write(f.Data); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
