package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"time"

	"github.com/monopolly/smtp/domain/pkg/keys"
)

// App is the domain command with its output writers.
type App struct {
	stdout io.Writer
	stderr io.Writer

	resolver keys.Resolver // DNS resolver used by -check
}

// New returns an App that writes to stdout and stderr.
func New(stdout, stderr io.Writer) *App {
	return &App{stdout: stdout, stderr: stderr, resolver: net.DefaultResolver}
}

// main runs the command and maps the result to the exit code.
func main() {
	a := New(os.Stdout, os.Stderr)
	err := a.Run(os.Args[1:])
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return
	default:
		fmt.Fprintf(os.Stderr, "domain: %v\n", err)
		os.Exit(1)
	}
}

// Run generates the key and the DNS records of the domain given in args,
// writes them as YAML to a file named after the domain and prints the file name.
// Without arguments or with -h it prints the usage to stdout and returns flag.ErrHelp.
// With -check it compares the published DNS records with the file of the domain instead.
// It panics if the output file already exists.
func (a *App) Run(args []string) error {
	if len(args) == 0 {
		a.usage()
		return flag.ErrHelp
	}
	domain, o, check, err := a.parse(args)
	if err != nil {
		return err
	}
	if check {
		return a.check(domain)
	}
	k, err := keys.New(domain, o)
	if err != nil {
		return err
	}

	err = k.Save(".")
	switch {
	case errors.Is(err, fs.ErrExist):
		panic("domain: " + err.Error())
	case err != nil:
		return err
	}

	fmt.Fprintln(a.stdout, k.File())
	return nil
}

// parse reads the flags and the single domain; flags may stand before or after it.
func (a *App) parse(args []string) (domain string, o keys.Options, check bool, err error) {
	set := flag.NewFlagSet("domain", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	k1 := set.Bool("1", false, "RSA 1024 key")
	k2 := set.Bool("2", false, "RSA 2048 key")
	k4 := set.Bool("4", false, "RSA 4096 key")
	ip := set.String("ip", "", "IP address of the mail server")
	sel := set.String("s", "", "DKIM selector")
	dm := set.String("dm", "", "address for DMARC and TLS reports")
	chk := set.Bool("check", false, "check the published DNS records")

	var names []string
	for {
		err = set.Parse(args)
		switch {
		case errors.Is(err, flag.ErrHelp):
			a.usage()
			return "", o, false, err
		case err != nil:
			return "", o, false, err
		}
		args = set.Args()
		if len(args) == 0 {
			break
		}
		names = append(names, args[0])
		args = args[1:]
	}

	if *chk && (*k1 || *k2 || *k4 || *ip != "" || *sel != "" || *dm != "") {
		return "", o, false, errors.New("-check cannot be combined with other flags")
	}
	o.Bits, err = a.size(*k1, *k2, *k4)
	if err != nil {
		return "", o, false, err
	}
	o.Selector = *sel
	o.Report = *dm
	if *ip != "" {
		o.IPs = strings.Split(*ip, ",")
	}
	switch len(names) {
	case 1:
		return names[0], o, *chk, nil
	case 0:
		return "", o, false, errors.New("domain is required")
	default:
		return "", o, false, fmt.Errorf("exactly one domain is required, got %d", len(names))
	}
}

// check compares the published DNS records with the file of the domain and prints one line per check.
// It returns an error if any check failed.
func (a *App) check(domain string) error {
	k, err := keys.Load(".", domain)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	results := k.Check(ctx, a.resolver)
	failed, warned := 0, 0
	for _, r := range results {
		fmt.Fprintf(a.stdout, "%-5s %-5s %s: %s\n", r.Status, r.Type, r.Name, r.Text)
		switch r.Status {
		case "fail":
			failed++
		case "warn":
			warned++
		}
	}
	fmt.Fprintln(a.stdout)
	switch {
	case failed > 0:
		return fmt.Errorf("%d of %d checks failed", failed, len(results))
	case warned > 0:
		fmt.Fprintf(a.stdout, "all %d checks passed, %d warnings\n", len(results), warned)
	default:
		fmt.Fprintf(a.stdout, "all %d checks passed\n", len(results))
	}
	return nil
}

// size returns the RSA key size selected by the flags; 2048 by default.
func (a *App) size(k1, k2, k4 bool) (int, error) {
	count := 0
	bits := 2048
	if k1 {
		count++
		bits = 1024
	}
	if k2 {
		count++
	}
	if k4 {
		count++
		bits = 4096
	}
	if count > 1 {
		return 0, errors.New("use only one of -1, -2, -4")
	}
	return bits, nil
}

// usage prints the command usage to stdout.
func (a *App) usage() {
	fmt.Fprint(a.stdout, usageText)
}

// usageText is the command usage.
const usageText = `usage: domain [-1|-2|-4] [-ip addr] [-s selector] [-dm addr] <domain>
       domain -check <domain>

Generates a DKIM key and the DNS setup of a mail domain
into a YAML file named after the domain.

  -1           RSA 1024 key
  -2           RSA 2048 key (default)
  -4           RSA 4096 key
  -ip addr     IP address of the mail server, IPv4 or IPv6; several separated by commas
  -s selector  DKIM selector (default: the generation date, YYYYMMDD)
  -dm addr     address for DMARC and TLS reports (default: postmaster@<domain>)
  -check       check the published DNS records against the file of the domain
  -h           this help

examples:
  domain example.com
  domain -4 -ip 203.0.113.5 -s mail example.com
  domain -ip 203.0.113.5,2001:db8::1 -dm reports@example.com example.com
  domain -check example.com
`
