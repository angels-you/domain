package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/monopolly/smtp/domain/pkg/keys"
)

// App is the domain command with its output writers.
type App struct {
	stdout io.Writer
	stderr io.Writer
}

// New returns an App that writes to stdout and stderr.
func New(stdout, stderr io.Writer) *App {
	return &App{stdout: stdout, stderr: stderr}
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

// Run generates the key and the setup files of the domain given in args.
// It returns flag.ErrHelp after printing the usage on -h.
// It panics if one of the output files already exists.
func (a *App) Run(args []string) error {
	domain, bits, err := a.parse(args)
	if err != nil {
		return err
	}
	k, err := keys.New(domain, bits)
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

	for _, f := range k.Files() {
		fmt.Fprintln(a.stdout, f.Name)
	}
	fmt.Fprintf(a.stdout, "next: read %s.help\n", k.Domain)
	return nil
}

// parse reads the flags and the single domain; flags may stand before or after it.
func (a *App) parse(args []string) (domain string, bits int, err error) {
	set := flag.NewFlagSet("domain", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	k1 := set.Bool("1", false, "RSA 1024 key (default)")
	k2 := set.Bool("2", false, "RSA 2048 key")
	k4 := set.Bool("4", false, "RSA 4096 key")

	var names []string
	for {
		err = set.Parse(args)
		switch {
		case errors.Is(err, flag.ErrHelp):
			a.usage()
			return "", 0, err
		case err != nil:
			return "", 0, err
		}
		args = set.Args()
		if len(args) == 0 {
			break
		}
		names = append(names, args[0])
		args = args[1:]
	}

	bits, err = a.size(*k1, *k2, *k4)
	if err != nil {
		return "", 0, err
	}
	switch len(names) {
	case 1:
		return names[0], bits, nil
	case 0:
		a.usage()
		return "", 0, errors.New("domain is required")
	default:
		return "", 0, fmt.Errorf("exactly one domain is required, got %d", len(names))
	}
}

// size returns the RSA key size selected by the flags; 1024 by default.
func (a *App) size(k1, k2, k4 bool) (int, error) {
	count := 0
	bits := 1024
	if k1 {
		count++
	}
	if k2 {
		count++
		bits = 2048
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

// usage prints the command usage to stderr.
func (a *App) usage() {
	fmt.Fprintln(a.stderr, "usage: domain [-1|-2|-4] <domain>")
	fmt.Fprintln(a.stderr, "  -1  RSA 1024 key (default)")
	fmt.Fprintln(a.stderr, "  -2  RSA 2048 key")
	fmt.Fprintln(a.stderr, "  -4  RSA 4096 key")
}
