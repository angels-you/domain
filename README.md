# domain

Generates a DKIM key and ready-to-use DNS setup files for a mail domain.

One command gives you the key pair, the DNS records (A, MX, SPF, DKIM, DMARC) and a step by step guide for setting up the domain.

# Install

Requires Go 1.24 or newer.

```bash
git clone <repository url>
cd domain
go install .
```

# Usage

```bash
domain example.com       # RSA 1024 (default, same as -1)
domain -2 example.com    # RSA 2048
domain -4 example.com    # RSA 4096
```

- Flags may stand before or after the domain; only one size flag is allowed.
- Files are written to the current directory.
- If any output file already exists, the command stops and writes nothing.
- IDN domains must be given in punycode.

# Output

- `example.com.key` - DKIM private key, PEM, mode 0600. Keep it on the mail server only.
- `example.com.pub` - public key, PEM.
- `example.com.dkim` - DNS records in zone file format.
- `example.com.helo` - HELO name, `mail.example.com`.
- `example.com.help` - setup guide: DNS records, reverse DNS, server settings, checks, key rotation.

Start with the `.help` file: it lists every record to add and how to verify the result.

The DKIM selector is the generation date, `YYYYMMDD`, so a new key can be published next to the old one. The mail server must sign with this selector.

# Library

The command is a thin wrapper over the `keys` package.

```go
import "github.com/monopolly/smtp/domain/pkg/keys"

k, err := keys.New("example.com", 2048)
if err != nil {
	return err
}
err = k.Save(".")
```

- `Keys` holds the domain, selector, HELO name, key size, both PEM keys and the DKIM TXT value.
- `Zone`, `Help` and `Files` return the generated content without writing it.
- `Save` returns an error wrapping `fs.ErrExist` when a file already exists.

# Tests

```bash
go test ./...
```
