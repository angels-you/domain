package keys

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"
)

// maxTXT is the longest single string of a TXT record.
const maxTXT = 255

const helpText = `Mail setup for {{.Domain}}

Files

  {{.Domain}}.key   DKIM private key (RSA {{.Bits}}, PEM). Secret: keep it on the mail server only.
  {{.Domain}}.pub   public key (PEM)
  {{.Domain}}.dkim  DNS records in zone file format
  {{.Domain}}.helo  HELO/EHLO host name: {{.Helo}}
  {{.Domain}}.help  this file

1. DNS records

  Add these records where the DNS of {{.Domain}} is hosted.
  Replace SERVER_IP with the public IP address of the mail server.

{{.Table}}

  - "@" is the domain itself. If the DNS panel wants full names, append the
    domain, for example {{.Selector}}._domainkey.{{.Domain}}
  - Enter each TXT value as one line. Most panels add the quotes themselves.
{{if .Long}}  - The DKIM value is longer than 255 characters. Most panels split it
    themselves; if yours refuses it, enter it as the quoted parts from
    {{.Domain}}.dkim.
{{end}}  - 10 in the MX record is the priority; many panels have a separate field for it.
  - A domain must have only one SPF record. If a TXT record starting with
    v=spf1 already exists, merge into it instead of adding a second one.
  - The same records in zone file format are in {{.Domain}}.dkim.

  What they do

  A      address of the mail server {{.Helo}}
  MX     where mail for {{.Domain}} is delivered
  SPF    which servers may send mail for the domain (TXT @) and for the HELO name (TXT mail)
  DKIM   public key that receivers use to verify the signature of your mail
  DMARC  what receivers do with mail that fails SPF and DKIM; reports go to postmaster@{{.Domain}}

2. Reverse DNS (PTR)

  Set at the hosting provider of the server, not in the DNS of the domain
  (usually called "rDNS" or "reverse DNS" in the server panel):

  SERVER_IP -> {{.Helo}}

  Without it large mail providers reject the mail or put it into spam.

3. Mail server

  HELO/EHLO name  {{.Helo}}
  DKIM domain     {{.Domain}} (d=)
  DKIM selector   {{.Selector}} (s=)
  DKIM key        {{.Domain}}.key

  The selector is the date the key was generated. The server must sign with
  exactly this selector, otherwise receivers cannot find the public key.

4. Check

  DNS changes take from a few minutes to a day to become visible.

  dig +short A {{.Helo}}
  dig +short MX {{.Domain}}
  dig +short TXT {{.Domain}}
  dig +short TXT {{.Selector}}._domainkey.{{.Domain}}
  dig +short TXT _dmarc.{{.Domain}}
  dig +short -x SERVER_IP

  The last command must print {{.Helo}}.

  Then send a message to a Gmail mailbox and open "Show original":
  SPF, DKIM and DMARC must all be PASS.

5. Key rotation

  Every generated key is random and gets the selector of its generation date.
  To replace the key: generate a new one, add its DKIM record next to the old
  one, switch the mail server to the new key and selector, and remove the old
  record a week later.
`

// helpTemplate is the parsed setup guide.
var helpTemplate = template.Must(template.New("help").Parse(helpText))

// record is one DNS record; name is relative to the domain ("@" is the domain itself).
type record struct {
	name  string
	kind  string
	value string
}

// helpData is the data of the help template.
type helpData struct {
	Keys
	Table string // DNS records as an indented table
	Long  bool   // the DKIM value does not fit into one TXT string
}

// Zone returns the DNS records in zone file format.
func (a *Keys) Zone() []byte {
	records := a.records()
	width := 0
	names := make([]string, len(records))
	for i, r := range records {
		names[i] = a.fullName(r.name)
		width = max(width, len(names[i]))
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "; DNS records for %s\n", a.Domain)
	b.WriteString("; Replace SERVER_IP with the public IP address of the mail server.\n")
	fmt.Fprintf(&b, "; Reverse DNS (PTR) is set at the hosting provider: SERVER_IP -> %s\n\n", a.Helo)
	for i, r := range records {
		value := r.value
		if r.kind == "TXT" {
			value = a.quote(value)
		}
		fmt.Fprintf(&b, "%-*sIN %-5s%s\n", width+2, names[i], r.kind, value)
	}
	return b.Bytes()
}

// Help returns the setup guide.
func (a *Keys) Help() []byte {
	data := helpData{
		Keys:  *a,
		Table: a.table(),
		Long:  len(a.DKIM) > maxTXT,
	}
	var b bytes.Buffer
	if err := helpTemplate.Execute(&b, data); err != nil {
		// unreachable: the template is fixed and matches helpData
		panic(fmt.Sprintf("keys: help: %v", err))
	}
	return b.Bytes()
}

// table returns the DNS records as the indented table of the help file.
func (a *Keys) table() string {
	records := a.records()
	width := 0
	for _, r := range records {
		width = max(width, len(r.name))
	}

	lines := []string{fmt.Sprintf("  %-6s%-*s%s", "TYPE", width+2, "NAME", "VALUE")}
	for _, r := range records {
		lines = append(lines, fmt.Sprintf("  %-6s%-*s%s", r.kind, width+2, r.name, r.value))
	}
	return strings.Join(lines, "\n")
}

// records returns the DNS records shared by the zone file and the help table.
func (a *Keys) records() []record {
	return []record{
		{name: "mail", kind: "A", value: "SERVER_IP"},
		{name: "@", kind: "MX", value: "10 " + a.Helo + "."},
		{name: "@", kind: "TXT", value: "v=spf1 mx a ~all"},
		{name: "mail", kind: "TXT", value: "v=spf1 a -all"},
		{name: a.Selector + "._domainkey", kind: "TXT", value: a.DKIM},
		{name: "_dmarc", kind: "TXT", value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + a.Domain},
	}
}

// fullName returns the absolute DNS name of a record name with the trailing dot.
func (a *Keys) fullName(name string) string {
	switch name {
	case "@":
		return a.Domain + "."
	default:
		return name + "." + a.Domain + "."
	}
}

// quote returns the TXT value as quoted strings of at most 255 bytes separated by a space.
func (a *Keys) quote(value string) string {
	var parts []string
	for len(value) > maxTXT {
		parts = append(parts, `"`+value[:maxTXT]+`"`)
		value = value[maxTXT:]
	}
	parts = append(parts, `"`+value+`"`)
	return strings.Join(parts, " ")
}
