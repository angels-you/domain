package keys

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

// fileDKIM is the dkim section of the domain file.
type fileDKIM struct {
	Selector   string `yaml:"selector"`
	Bits       int    `yaml:"bits"`
	PublicKey  string `yaml:"public_key"`
	PrivateKey string `yaml:"private_key"`
}

// fileRecord is one item of the dns list of the domain file.
type fileRecord struct {
	Type  string `yaml:"type"`
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// fileData is the data of the domain file.
type fileData struct {
	Domain  string       `yaml:"domain"`
	Helo    string       `yaml:"helo"`
	Created string       `yaml:"created"`
	IPs     []string     `yaml:"ip"`
	DKIM    fileDKIM     `yaml:"dkim"`
	DNS     []fileRecord `yaml:"dns"`
}

// Load reads the file of the domain from dir. The dns list of the file is taken as is.
func Load(dir, domain string) (*Keys, error) {
	a := &Keys{}
	name, err := a.normalize(domain)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := a.parse(name, data); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return a, nil
}

// parse fills the keys from the content of the domain file.
func (a *Keys) parse(name string, data []byte) error {
	var f fileData
	if err := yaml.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("not a valid YAML file: %w", err)
	}
	switch {
	case f.Domain != name:
		return fmt.Errorf("domain in the file is %q, want %q", f.Domain, name)
	case f.Helo == "":
		return errors.New("helo is empty")
	case f.DKIM.Selector == "":
		return errors.New("dkim selector is empty")
	case len(f.DNS) == 0:
		return errors.New("dns list is empty")
	}
	a.Domain = f.Domain
	a.Helo = f.Helo
	a.Created = f.Created
	a.IPs = f.IPs
	a.Selector = f.DKIM.Selector
	a.Bits = f.DKIM.Bits
	a.Public = []byte(f.DKIM.PublicKey)
	a.Private = []byte(f.DKIM.PrivateKey)

	block, _ := pem.Decode(a.Public)
	if block == nil {
		return errors.New("dkim public_key is not a PEM block")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return fmt.Errorf("dkim public_key: %w", err)
	}
	a.DKIM = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(block.Bytes)

	for _, r := range f.DNS {
		a.records = append(a.records, Record{Type: r.Type, Name: r.Name, Value: r.Value})
		if r.Name == "_dmarc" {
			_, rest, ok := strings.Cut(r.Value, "rua=mailto:")
			if ok {
				a.Report = a.token(rest)
			}
		}
	}
	return nil
}

// token returns the text up to the first ';', space or comma.
func (a *Keys) token(s string) string {
	end := strings.IndexAny(s, "; ,")
	if end < 0 {
		return s
	}
	return s[:end]
}
