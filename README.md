# domain

Generates a DKIM key and the DNS setup of a mail domain as one YAML file, and checks that the DNS records are published.

# Install

Requires Go 1.24 or newer.

```bash
git clone <repository url>
cd domain
go install .
```

# Usage

```bash
domain                   # help: syntax, flags, examples
domain example.com       # RSA 2048 (default, same as -2)
domain -1 example.com    # RSA 1024
domain -4 example.com    # RSA 4096
domain -ip 203.0.113.5,2001:db8::1 -s mail -dm reports@example.com example.com
domain -check example.com
```

- `-ip addr` is the IP address of the mail server, IPv4 or IPv6; several are separated by commas. Without it the file contains the placeholder `SERVER_IP`.
- `-s selector` is the DKIM selector. The default is the generation date, `YYYYMMDD`, so a new key can be published next to the old one during rotation.
- `-dm addr` is the address for DMARC and TLS reports. The default is `postmaster@<domain>`.
- Flags may stand before or after the domain; only one size flag is allowed.
- The file is named after the domain, `example.com`, without an extension. It is written to the current directory with mode 0600.
- If the file already exists, the command stops and writes nothing.
- IDN domains must be given in punycode.

# Output

The content of the file is YAML: the data first, then a setup guide in comments.

```yaml
# Mail setup for example.com. The setup guide is at the end of this file.

domain: example.com
helo: mail.example.com
created: "2026-12-12"
ip:
  - "203.0.113.5"

dkim:
  selector: "20261212"
  bits: 2048

  public_key: |
    -----BEGIN PUBLIC KEY-----
    ...
    -----END PUBLIC KEY-----

  private_key: |
    -----BEGIN RSA PRIVATE KEY-----
    ...
    -----END RSA PRIVATE KEY-----

dns:
  - type: A
    name: "mail"
    value: "203.0.113.5"
  - type: MX
    name: "@"
    value: "10 mail.example.com."
  - type: TXT
    name: "@"
    value: "v=spf1 mx a ~all"
  - type: TXT
    name: "mail"
    value: "v=spf1 a -all"
  - type: TXT
    name: "20261212._domainkey"
    value: "v=DKIM1; k=rsa; p=..."
  - type: TXT
    name: "_dmarc"
    value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"
  - type: TXT
    name: "_smtp._tls"
    value: "v=TLSRPTv1; rua=mailto:postmaster@example.com"

# Setup guide
#
# 1. DNS records
# ...
```

- The `ip` list is present only when `-ip` was given.
- The guide at the end of the file covers the DNS records, reverse DNS, mail server settings, checks and key rotation, with the values of the domain filled in.
- The file contains the private key: keep it on the mail server only.

# Check

```bash
domain -check example.com
```

Reads the file `example.com` from the current directory and compares the published DNS with its `dns` list, then checks reverse DNS of the server addresses.

```
ok    A     mail.example.com: 203.0.113.5
ok    MX    example.com: mail.example.com
warn  TXT   example.com: differs: published "v=spf1 mx a include:_spf.example.net ~all"
fail  TXT   20261212._domainkey.example.com: no v=DKIM1 record
ok    PTR   203.0.113.5: mail.example.com
```

- `fail` means a record is missing or wrong; the command exits with code 1.
- `warn` means a policy record (SPF, DMARC, TLS reports) is published but differs from the file, for example after merging SPF records. Warnings do not fail the check.
- The DKIM record is compared by its public key only.

# Library

The command is a thin wrapper over the `keys` package.

```go
import "github.com/monopolly/smtp/domain/pkg/keys"

k, err := keys.New("example.com", keys.Options{IPs: []string{"203.0.113.5"}})
if err != nil {
	return err
}
err = k.Save(".")

k, err = keys.Load(".", "example.com")
results := k.Check(ctx, net.DefaultResolver)
```

- `Options` sets the key size, selector, server addresses and report address; the zero value gives RSA 2048 and the defaults.
- `Keys` holds the domain, HELO name, creation date, addresses, selector, key size, both PEM keys and the DKIM TXT value.
- `Records` returns the DNS records, `Help` the setup guide, `YAML` the file content, `File` the file name.
- `Save` returns an error wrapping `fs.ErrExist` when the file already exists.
- `Load` reads a saved file; `Check` returns one result per record.

# Tests

```bash
go test ./...
```
