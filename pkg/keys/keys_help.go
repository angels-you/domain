package keys

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"text/template"
)

// maxTXT is the longest single string of a TXT record.
const maxTXT = 255

const helpText = `Setup guide

1. DNS records

  Add the records from the "dns" list above where the DNS of {{.Domain}} is
  hosted.{{if not .IPs}} Replace SERVER_IP with the public IP address of the mail server.{{end}}

  - "@" is the domain itself. If the DNS panel wants full names, append the
    domain, for example {{.Selector}}._domainkey.{{.Domain}}
  - Enter each TXT value as one line, without the quotes around it in this
    file. Most panels add the quotes themselves.
{{if .Long}}  - The DKIM value is longer than 255 characters. Most panels split it
    themselves; if yours refuses it, split it into quoted parts of at most
    255 characters.
{{end}}{{if .Foreign}}  - Reports go to another domain. {{.ReportHost}} must publish the TXT record
    {{.Domain}}._report._dmarc.{{.ReportHost}} with the value v=DMARC1,
    otherwise receivers do not send DMARC reports.
{{end}}  - 10 in the MX record is the priority; many panels have a separate field for it.
  - A domain must have only one SPF record. If a TXT record starting with
    v=spf1 already exists, merge into it instead of adding a second one.

  What they do

  A       address of the mail server {{.Helo}}
{{if .IPv6}}  AAAA    IPv6 address of the mail server {{.Helo}}
{{end}}  MX      where mail for {{.Domain}} is delivered
  SPF     which servers may send mail for the domain (TXT @) and for the HELO name (TXT mail)
  DKIM    public key that receivers use to verify the signature of your mail
  DMARC   what receivers do with mail that fails SPF and DKIM; reports go to {{.Report}}
  TLSRPT  where other servers send reports about TLS problems when delivering to {{.Domain}}; reports go to {{.Report}}

2. Reverse DNS (PTR)

  Set at the hosting provider of the server, not in the DNS of the domain
  (usually called "rDNS" or "reverse DNS" in the server panel):

{{range .Addrs}}  {{.}} -> {{$.Helo}}
{{end}}
  Without it large mail providers reject the mail or put it into spam.

3. Mail server

  HELO/EHLO name  {{.Helo}}
  DKIM domain     {{.Domain}} (d=)
  DKIM selector   {{.Selector}} (s=)
  DKIM key        dkim.private_key of this file (RSA {{.Bits}})

  This file contains the private key: keep it on the mail server only.
  The server must sign with exactly this selector, otherwise receivers cannot
  find the public key.

4. Check

  DNS changes take from a few minutes to a day to become visible.

  All records at once, from the directory of this file:

  domain -check <domain>

  Or one by one:

  dig +short A {{.Helo}}
{{if .IPv6}}  dig +short AAAA {{.Helo}}
{{end}}  dig +short MX {{.Domain}}
  dig +short TXT {{.Domain}}
  dig +short TXT {{.Selector}}._domainkey.{{.Domain}}
  dig +short TXT _dmarc.{{.Domain}}
  dig +short TXT _smtp._tls.{{.Domain}}
{{range .Addrs}}  dig +short -x {{.}}
{{end}}
  {{if .Several}}The -x commands must{{else}}The last command must{{end}} print {{.Helo}}.

  Then send a message to a Gmail mailbox and open "Show original":
  SPF, DKIM and DMARC must all be PASS.

5. Key rotation

  Every generated key is random. By default the selector is the generation
  date, so a new key gets a new selector; with -s choose a selector that is not
  in use.
  To replace the key: generate a new one, add its DKIM record next to the old
  one, switch the mail server to the new key and selector, and remove the old
  record a week later.
`

// helpTemplate is the parsed setup guide.
var helpTemplate = template.Must(template.New("help").Parse(helpText))

// helpData is the data of the help template.
type helpData struct {
	Domain     string
	Helo       string
	Selector   string
	Bits       int
	Report     string
	IPs        []string // addresses given by the user
	Addrs      []string // IPs, or the SERVER_IP placeholder if none were given
	IPv6       bool     // an IPv6 address is present
	Several    bool     // more than one address
	Foreign    bool     // the report address is on another domain
	ReportHost string   // domain of the report address
	Long       bool     // the DKIM value does not fit into one TXT string
}

// Help returns the setup guide as plain text.
func (a *Keys) Help() []byte {
	data := helpData{
		Domain:   a.Domain,
		Helo:     a.Helo,
		Selector: a.Selector,
		Bits:     a.Bits,
		Report:   a.Report,
		IPs:      a.IPs,
		Addrs:    a.IPs,
		Several:  len(a.IPs) > 1,
		Long:     len(a.DKIM) > maxTXT,
	}
	_, data.ReportHost, _ = strings.Cut(a.Report, "@")
	data.Foreign = data.ReportHost != a.Domain
	for _, ip := range a.IPs {
		if !netip.MustParseAddr(ip).Is4() {
			data.IPv6 = true
		}
	}
	if len(a.IPs) == 0 {
		data.Addrs = []string{"SERVER_IP"}
	}
	var b bytes.Buffer
	if err := helpTemplate.Execute(&b, data); err != nil {
		// unreachable: the template is fixed and matches helpData
		panic(fmt.Sprintf("keys: help: %v", err))
	}
	return b.Bytes()
}

// comment returns the text as YAML comment lines: "# " before each line, a bare "#" for empty ones.
func (a *Keys) comment(text []byte) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(string(text), "\n"), "\n") {
		switch line {
		case "":
			b.WriteString("#\n")
		default:
			b.WriteString("# " + line + "\n")
		}
	}
	return b.String()
}
