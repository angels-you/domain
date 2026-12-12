package keys

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// fakeResolver answers from maps; a missing key is a not found error.
type fakeResolver struct {
	hosts  map[string][]string
	mx     map[string][]string
	txt    map[string][]string
	addrs  map[string][]string
	broken string // name whose lookups fail with a server error
}

// get returns the values of the key or the error of the fake.
func (f *fakeResolver) get(m map[string][]string, key string) ([]string, error) {
	if key == f.broken {
		return nil, errors.New("server failure")
	}
	v, ok := m[key]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: key, IsNotFound: true}
	}
	return v, nil
}

// LookupHost returns the addresses of the host.
func (f *fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return f.get(f.hosts, host)
}

// LookupMX returns the MX records of the name.
func (f *fakeResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	hosts, err := f.get(f.mx, name)
	var out []*net.MX
	for _, h := range hosts {
		out = append(out, &net.MX{Host: h, Pref: 10})
	}
	return out, err
}

// LookupTXT returns the TXT records of the name.
func (f *fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f.get(f.txt, name)
}

// LookupAddr returns the names of the address.
func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return f.get(f.addrs, addr)
}

// publish fills the fake with everything the keys describe; the SERVER_IP placeholder is published as 203.0.113.9.
func (f *fakeResolver) publish(k *Keys) {
	f.hosts = map[string][]string{}
	f.mx = map[string][]string{}
	f.txt = map[string][]string{}
	f.addrs = map[string][]string{}
	for _, rec := range k.Records() {
		name := k.fullName(rec.Name)
		switch rec.Type {
		case "A", "AAAA":
			value := rec.Value
			if value == "SERVER_IP" {
				value = "203.0.113.9"
			}
			f.hosts[name] = append(f.hosts[name], value)
		case "MX":
			f.mx[name] = append(f.mx[name], strings.Fields(rec.Value)[1])
		case "TXT":
			f.txt[name] = append(f.txt[name], rec.Value)
		}
	}
	for _, ip := range f.hosts[k.Helo] {
		f.addrs[ip] = []string{k.Helo + "."}
	}
}

// set replaces the answers of one field and key; no values remove the key.
func (f *fakeResolver) set(field, key string, values []string) {
	m := map[string]map[string][]string{"hosts": f.hosts, "mx": f.mx, "txt": f.txt, "addrs": f.addrs}[field]
	switch len(values) {
	case 0:
		delete(m, key)
	default:
		m[key] = values
	}
}

// find returns the result with the type and name or fails the test.
func find(t *testing.T, results []Result, typ, name string) Result {
	t.Helper()
	for _, r := range results {
		if r.Type == typ && r.Name == name {
			return r
		}
	}
	t.Fatalf("no %s %s in %+v", typ, name, results)
	return Result{}
}

// allOK fails the test if any result is not ok and returns the number of results.
func allOK(t *testing.T, results []Result) int {
	t.Helper()
	for _, r := range results {
		if r.Status != "ok" {
			t.Errorf("not ok: %+v", r)
		}
	}
	return len(results)
}

// TestCheckOK checks a correctly published setup without addresses and with two addresses.
func TestCheckOK(t *testing.T) {
	cases := []struct {
		o    Options
		want int
	}{
		{o: Options{Bits: 1024}, want: 8},
		{o: Options{Bits: 1024, IPs: []string{"203.0.113.5", "2001:DB8::1"}}, want: 10},
	}
	for _, c := range cases {
		k := mustNew(t, "angels.you", c.o)
		f := &fakeResolver{}
		f.publish(k)
		if got := allOK(t, k.Check(context.Background(), f)); got != c.want {
			t.Errorf("%d results, want %d", got, c.want)
		}
	}
}

// TestCheckPlaceholder checks the text of the SERVER_IP placeholder and the PTR fallback.
func TestCheckPlaceholder(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	f := &fakeResolver{}
	f.publish(k)
	results := k.Check(context.Background(), f)
	if r := find(t, results, "A", "mail.angels.you"); r.Text != "203.0.113.9" {
		t.Errorf("A: %+v", r)
	}
	if r := find(t, results, "PTR", "203.0.113.9"); r.Text != "mail.angels.you" {
		t.Errorf("PTR: %+v", r)
	}
}

// TestCheckProblems checks one failure or warning per case.
func TestCheckProblems(t *testing.T) {
	ips := []string{"203.0.113.5", "2001:DB8::1"}
	other := mustNew(t, "angels.you", Options{Bits: 1024})
	cases := []struct {
		name   string
		field  string
		key    string
		values []string
		typ    string
		domain string // name of the result
		status string
		text   string
	}{
		{name: "A not found", field: "hosts", key: "mail.angels.you", typ: "A", domain: "mail.angels.you", status: "fail", text: "not found"},
		{name: "A other address", field: "hosts", key: "mail.angels.you", values: []string{"203.0.113.77", "2001:db8::1"}, typ: "A", domain: "mail.angels.you", status: "fail", text: "expected 203.0.113.5, found 203.0.113.77, 2001:db8::1"},
		{name: "AAAA other case", field: "hosts", key: "mail.angels.you", values: []string{"203.0.113.5", "2001:db8:0::1"}, typ: "AAAA", domain: "mail.angels.you", status: "ok", text: "2001:db8::1"},
		{name: "MX elsewhere", field: "mx", key: "angels.you", values: []string{"mx.other.org."}, typ: "MX", domain: "angels.you", status: "fail", text: "expected mail.angels.you, found mx.other.org"},
		{name: "MX not found", field: "mx", key: "angels.you", typ: "MX", domain: "angels.you", status: "fail", text: "not found"},
		{name: "MX case and dot", field: "mx", key: "angels.you", values: []string{"MAIL.Angels.YOU."}, typ: "MX", domain: "angels.you", status: "ok", text: "mail.angels.you"},
		{name: "SPF missing", field: "txt", key: "angels.you", values: []string{"google-site-verification=x"}, typ: "TXT", domain: "angels.you", status: "fail", text: "no v=spf1 record"},
		{name: "SPF twice", field: "txt", key: "angels.you", values: []string{"v=spf1 mx a ~all", "v=spf1 -all"}, typ: "TXT", domain: "angels.you", status: "fail", text: "2 v=spf1 records, only one is allowed"},
		{name: "SPF different", field: "txt", key: "angels.you", values: []string{"v=spf1 include:_spf.example.org -all"}, typ: "TXT", domain: "angels.you", status: "warn", text: `differs: published "v=spf1 include:_spf.example.org -all"`},
		{name: "SPF spaces", field: "txt", key: "angels.you", values: []string{"v=spf1  mx a   ~all "}, typ: "TXT", domain: "angels.you", status: "ok"},
		{name: "DKIM other key", field: "txt", key: other.Selector + "._domainkey.angels.you", values: []string{other.DKIM + "AAAA"}, typ: "TXT", domain: other.Selector + "._domainkey.angels.you", status: "fail", text: "public key differs from the key in the file"},
		{name: "DMARC different", field: "txt", key: "_dmarc.angels.you", values: []string{"v=DMARC1; p=reject"}, typ: "TXT", domain: "_dmarc.angels.you", status: "warn", text: "differs"},
		{name: "TLSRPT missing", field: "txt", key: "_smtp._tls.angels.you", typ: "TXT", domain: "_smtp._tls.angels.you", status: "fail", text: "no v=TLSRPTv1 record"},
		{name: "PTR elsewhere", field: "addrs", key: "203.0.113.5", values: []string{"host.other.org."}, typ: "PTR", domain: "203.0.113.5", status: "fail", text: "expected mail.angels.you, found host.other.org."},
		{name: "PTR not found", field: "addrs", key: "203.0.113.5", typ: "PTR", domain: "203.0.113.5", status: "fail", text: "not found"},
		{name: "PTR case and dot", field: "addrs", key: "203.0.113.5", values: []string{"MAIL.ANGELS.YOU."}, typ: "PTR", domain: "203.0.113.5", status: "ok", text: "mail.angels.you"},
	}
	for _, c := range cases {
		k := mustNew(t, "angels.you", Options{Bits: 1024, IPs: ips, Selector: other.Selector})
		f := &fakeResolver{}
		f.publish(k)
		f.set(c.field, c.key, c.values)
		r := find(t, k.Check(context.Background(), f), c.typ, c.domain)
		if r.Status != c.status || !strings.Contains(r.Text, c.text) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

// TestCheckDKIMExtra checks that extra tags and spaces inside p= do not matter for the same key.
func TestCheckDKIMExtra(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	f := &fakeResolver{}
	f.publish(k)
	p := k.DKIM[strings.Index(k.DKIM, "p=")+2:]
	value := "v=DKIM1; k=rsa; t=s; p=" + p[:40] + " " + p[40:100] + "  " + p[100:] + " ; s=email"
	name := k.Selector + "._domainkey.angels.you"
	f.txt[name] = []string{value}
	if r := find(t, k.Check(context.Background(), f), "TXT", name); r.Status != "ok" {
		t.Errorf("%+v", r)
	}
}

// TestCheckErrors checks that a lookup error other than not found is a failure with its text.
func TestCheckErrors(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024, IPs: []string{"203.0.113.5"}})
	for _, broken := range []string{"mail.angels.you", "angels.you", "_dmarc.angels.you", "203.0.113.5"} {
		f := &fakeResolver{}
		f.publish(k)
		f.broken = broken
		n := 0
		for _, r := range k.Check(context.Background(), f) {
			if r.Status == "fail" && r.Text == "server failure" {
				n++
			}
		}
		if n == 0 {
			t.Errorf("%s: no failure with the error text", broken)
		}
	}
}

// TestCheckHeloError checks the PTR fallback when the HELO name does not resolve or fails.
func TestCheckHeloError(t *testing.T) {
	k := mustNew(t, "angels.you", Options{Bits: 1024})
	f := &fakeResolver{}
	f.publish(k)
	delete(f.hosts, k.Helo)
	if r := find(t, k.Check(context.Background(), f), "PTR", k.Helo); r.Status != "fail" || r.Text != "no address to check" {
		t.Errorf("%+v", r)
	}
	f.publish(k)
	f.broken = k.Helo
	if r := find(t, k.Check(context.Background(), f), "PTR", k.Helo); r.Status != "fail" || r.Text != "server failure" {
		t.Errorf("%+v", r)
	}
}
