package keys

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Resolver looks up DNS records; *net.Resolver implements it.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// Result is the outcome of checking one record.
type Result struct {
	Status string // "ok", "warn" or "fail"
	Type   string // record type: A, AAAA, MX, TXT or PTR
	Name   string // full DNS name that was looked up, without the trailing dot; the address for PTR
	Text   string // what was found or what is wrong
}

// Check looks up every record of the dns list, then reverse DNS, and returns one Result per check, in order.
func (a *Keys) Check(ctx context.Context, r Resolver) []Result {
	var results []Result
	for _, rec := range a.records {
		name := a.fullName(rec.Name)
		switch rec.Type {
		case "A", "AAAA":
			results = append(results, a.checkAddr(ctx, r, rec, name))
		case "MX":
			results = append(results, a.checkMX(ctx, r, rec, name))
		case "TXT":
			results = append(results, a.checkTXT(ctx, r, rec, name))
		default:
			results = append(results, Result{Status: "fail", Type: rec.Type, Name: name, Text: "unsupported record type"})
		}
	}
	return append(results, a.checkPTR(ctx, r)...)
}

// fullName returns the full DNS name of a record name relative to the domain.
func (a *Keys) fullName(name string) string {
	if name == "@" {
		return a.Domain
	}
	return name + "." + a.Domain
}

// missing reports whether the error is a "not found" DNS answer.
func (a *Keys) missing(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

// host returns the host name lower-cased and without the trailing dot.
func (a *Keys) host(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// list returns the items joined with ", " or "not found" if there are none.
func (a *Keys) list(items []string) string {
	if len(items) == 0 {
		return "not found"
	}
	return strings.Join(items, ", ")
}

// expected returns the "expected X, found Y" text.
func (a *Keys) expected(want string, found []string) string {
	if len(found) == 0 {
		return "not found"
	}
	return fmt.Sprintf("expected %s, found %s", want, strings.Join(found, ", "))
}

// checkAddr checks an A or AAAA record.
func (a *Keys) checkAddr(ctx context.Context, r Resolver, rec Record, name string) Result {
	res := Result{Status: "fail", Type: rec.Type, Name: name}
	found, err := r.LookupHost(ctx, name)
	if err != nil && !a.missing(err) {
		res.Text = err.Error()
		return res
	}
	if rec.Value == "SERVER_IP" {
		res.Text = a.list(found)
		if len(found) > 0 {
			res.Status = "ok"
		}
		return res
	}
	want, err := netip.ParseAddr(rec.Value)
	if err != nil {
		res.Text = fmt.Sprintf("invalid address %q in the file", rec.Value)
		return res
	}
	for _, s := range found {
		got, err := netip.ParseAddr(s)
		if err == nil && got == want {
			res.Status = "ok"
			res.Text = rec.Value
			return res
		}
	}
	res.Text = a.expected(rec.Value, found)
	return res
}

// checkMX checks an MX record.
func (a *Keys) checkMX(ctx context.Context, r Resolver, rec Record, name string) Result {
	res := Result{Status: "fail", Type: rec.Type, Name: name}
	fields := strings.Fields(rec.Value)
	if len(fields) != 2 {
		res.Text = fmt.Sprintf("invalid MX value %q in the file", rec.Value)
		return res
	}
	want := a.host(fields[1])
	mx, err := r.LookupMX(ctx, name)
	if err != nil && !a.missing(err) {
		res.Text = err.Error()
		return res
	}
	var found []string
	for _, m := range mx {
		host := a.host(m.Host)
		if host == want {
			res.Status = "ok"
			res.Text = host
			return res
		}
		found = append(found, host)
	}
	res.Text = a.expected(want, found)
	return res
}

// checkTXT checks a TXT record.
func (a *Keys) checkTXT(ctx context.Context, r Resolver, rec Record, name string) Result {
	res := Result{Status: "fail", Type: rec.Type, Name: name}
	txt, err := r.LookupTXT(ctx, name)
	if err != nil && !a.missing(err) {
		res.Text = err.Error()
		return res
	}
	tag := rec.Value
	if i := strings.IndexAny(tag, "; "); i >= 0 {
		tag = tag[:i]
	}
	var found []string
	for _, s := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), strings.ToLower(tag)) {
			found = append(found, s)
		}
	}
	switch {
	case len(found) == 0:
		res.Text = "no " + tag + " record"
		return res
	case len(found) > 1:
		res.Text = fmt.Sprintf("%d %s records, only one is allowed", len(found), tag)
		return res
	}

	switch {
	case strings.EqualFold(tag, "v=DKIM1"):
		if a.tagP(found[0]) != a.tagP(rec.Value) {
			res.Text = "public key differs from the key in the file"
			return res
		}
		res.Status = "ok"
		res.Text = "public key matches"
	case strings.Join(strings.Fields(found[0]), " ") != strings.Join(strings.Fields(rec.Value), " "):
		res.Status = "warn"
		res.Text = fmt.Sprintf("differs: published %q", found[0])
	default:
		res.Status = "ok"
		res.Text = "matches the file"
	}
	return res
}

// tagP returns the value of the p= tag of a DKIM record without whitespace.
func (a *Keys) tagP(value string) string {
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "p=") {
			return strings.Join(strings.Fields(part[2:]), "")
		}
	}
	return ""
}

// checkPTR checks the reverse DNS of the mail server addresses.
func (a *Keys) checkPTR(ctx context.Context, r Resolver) []Result {
	addrs := a.IPs
	if len(addrs) == 0 {
		found, err := r.LookupHost(ctx, a.Helo)
		if err != nil && !a.missing(err) {
			return []Result{{Status: "fail", Type: "PTR", Name: a.Helo, Text: err.Error()}}
		}
		addrs = found
	}
	if len(addrs) == 0 {
		return []Result{{Status: "fail", Type: "PTR", Name: a.Helo, Text: "no address to check"}}
	}

	var results []Result
	for _, addr := range addrs {
		res := Result{Status: "fail", Type: "PTR", Name: addr}
		names, err := r.LookupAddr(ctx, addr)
		switch {
		case err != nil && !a.missing(err):
			res.Text = err.Error()
		case a.hasHost(names, a.Helo):
			res.Status = "ok"
			res.Text = a.Helo
		default:
			res.Text = a.expected(a.Helo, names)
		}
		results = append(results, res)
	}
	return results
}

// hasHost reports whether the names contain the host, ignoring case and trailing dots.
func (a *Keys) hasHost(names []string, host string) bool {
	for _, n := range names {
		if a.host(n) == a.host(host) {
			return true
		}
	}
	return false
}
