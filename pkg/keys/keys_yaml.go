package keys

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"text/template"
)

const yamlText = `# Mail setup for {{.Domain}}. The setup guide is at the end of this file.

domain: {{.Domain}}
helo: {{.Helo}}
created: "{{.Created}}"
{{if .IPs}}ip:
{{range .IPs}}  - "{{.}}"
{{end}}{{end}}
dkim:
  selector: "{{.Selector}}"
  bits: {{.Bits}}

  public_key: |
{{.Public}}

  private_key: |
{{.Private}}

dns:
{{range .Records}}  - type: {{.Type}}
    name: "{{.Name}}"
    value: "{{.Value}}"
{{end}}
{{.Guide}}`

// yamlTemplate is the parsed domain file.
var yamlTemplate = template.Must(template.New("yaml").Parse(yamlText))

// Record is one DNS record; Name is relative to the domain ("@" is the domain itself).
type Record struct {
	Type  string
	Name  string
	Value string
}

// yamlData is the data of the yaml template.
type yamlData struct {
	Domain   string
	Helo     string
	Created  string
	IPs      []string
	Selector string
	Bits     int
	Public   string // public key PEM indented for a block scalar
	Private  string // private key PEM indented for a block scalar
	Records  []Record
	Guide    string // setup guide as YAML comments
}

// File returns the name of the output file: the domain itself, without an extension.
func (a *Keys) File() string {
	return a.Domain
}

// YAML returns the content of the output file: the domain, the DKIM keys, the DNS records and the setup guide as comments.
func (a *Keys) YAML() []byte {
	data := yamlData{
		Domain:   a.Domain,
		Helo:     a.Helo,
		Created:  a.Created,
		IPs:      a.IPs,
		Selector: a.Selector,
		Bits:     a.Bits,
		Public:   a.indent(a.Public),
		Private:  a.indent(a.Private),
		Records:  a.Records(),
		Guide:    a.comment(a.Help()),
	}
	var b bytes.Buffer
	if err := yamlTemplate.Execute(&b, data); err != nil {
		// unreachable: the template is fixed and matches yamlData
		panic(fmt.Sprintf("keys: yaml: %v", err))
	}
	return b.Bytes()
}

// Records returns the DNS records of the domain.
func (a *Keys) Records() []Record {
	return a.records
}

// build creates the DNS records: A and AAAA for the addresses, then MX, SPF, DKIM, DMARC and TLSRPT.
func (a *Keys) build() []Record {
	var records []Record
	switch len(a.IPs) {
	case 0:
		records = append(records, Record{Type: "A", Name: "mail", Value: "SERVER_IP"})
	default:
		for _, ip := range a.IPs {
			if netip.MustParseAddr(ip).Is4() {
				records = append(records, Record{Type: "A", Name: "mail", Value: ip})
			}
		}
		for _, ip := range a.IPs {
			if !netip.MustParseAddr(ip).Is4() {
				records = append(records, Record{Type: "AAAA", Name: "mail", Value: ip})
			}
		}
	}
	return append(records,
		Record{Type: "MX", Name: "@", Value: "10 " + a.Helo + "."},
		Record{Type: "TXT", Name: "@", Value: "v=spf1 mx a ~all"},
		Record{Type: "TXT", Name: "mail", Value: "v=spf1 a -all"},
		Record{Type: "TXT", Name: a.Selector + "._domainkey", Value: a.DKIM},
		Record{Type: "TXT", Name: "_dmarc", Value: "v=DMARC1; p=quarantine; rua=mailto:" + a.Report},
		Record{Type: "TXT", Name: "_smtp._tls", Value: "v=TLSRPTv1; rua=mailto:" + a.Report},
	)
}

// indent returns the PEM lines indented by four spaces, without the trailing newline.
func (a *Keys) indent(pem []byte) string {
	lines := strings.Split(strings.TrimSuffix(string(pem), "\n"), "\n")
	return "    " + strings.Join(lines, "\n    ")
}
