package resolve

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// fakeDNS answers AAAA for v6only.example.com and nothing else (NOERROR, no
// answer), like a host that only has an IPv6 address.
func fakeDNS(t *testing.T) string {
	addr, _ := fakeDNSCounting(t)
	return addr
}

// fakeDNSCounting is fakeDNS that also counts the AAAA questions it receives.
func fakeDNSCounting(t *testing.T) (string, *int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var aaaa int32
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeAAAA {
			atomic.AddInt32(&aaaa, 1)
		}
		if q.Qtype == dns.TypeAAAA && q.Name == "v6only.example.com." {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::1"),
			})
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &aaaa
}

// With -nW every host is resolved, and a host with only an AAAA record is a
// real host. It must come out as a subdomain, not as a resolution error.
func TestResolutionPoolKeepsIPv6OnlyHost(t *testing.T) {
	addr := fakeDNS(t)
	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resolver := New()
	resolver.DNSClient = client

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool := resolver.NewResolutionPoolWithCtx(ctx, 1, true)
	go func() {
		pool.Tasks <- HostEntry{Domain: "example.com", Host: "v6only.example.com", Source: "test"}
		close(pool.Tasks)
	}()
	var got []Result
	for r := range pool.Results {
		got = append(got, r)
	}
	if len(got) != 1 || got[0].Type != Subdomain {
		t.Fatalf("results = %+v, want one Subdomain result for the IPv6-only host", got)
	}
}

// The client asks A and AAAA once per host. An IPv6-only host must not cost a
// second AAAA question.
func TestLookupAddrsAsksAAAAOnce(t *testing.T) {
	addr, aaaa := fakeDNSCounting(t)
	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := lookupAddrs(client, "v6only.example.com")
	if err != nil || len(got) != 1 || got[0] != "2001:db8::1" {
		t.Fatalf("lookupAddrs = %v, %v", got, err)
	}
	if n := atomic.LoadInt32(aaaa); n != 1 {
		t.Fatalf("AAAA questions = %d, want 1", n)
	}
}

// fakeDNSDual answers A for dual.example.com and SERVFAIL for its AAAA, and
// answers A for plain.example.com.
func fakeDNSDual(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch {
		case q.Qtype == dns.TypeA && q.Name == "v6ok.example.com.":
			m.Rcode = dns.RcodeServerFailure
		case q.Qtype == dns.TypeAAAA && q.Name == "v6ok.example.com.":
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::2"),
			})
		case q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.7"),
			})
		case q.Qtype == dns.TypeAAAA:
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// A client built with dnsx.New directly (the Resolver.DNSClient field is public)
// carries no question types; QueryMultiple would then send no question at all.
func TestLookupAddrsPlainDNSXClient(t *testing.T) {
	addr := fakeDNSDual(t)
	client, err := dnsx.New(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := lookupAddrs(client, "dual.example.com")
	if err != nil || len(got) != 1 || got[0] != "192.0.2.7" {
		t.Fatalf("lookupAddrs = %v, %v", got, err)
	}
	if len(client.Options.QuestionTypes) != 0 {
		t.Fatalf("the caller's client options were changed: %v", client.Options.QuestionTypes)
	}
}

// A host with an A record keeps resolving when its AAAA question fails.
func TestLookupAddrsKeepsARecordsWhenAAAAFails(t *testing.T) {
	addr := fakeDNSDual(t)
	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := lookupAddrs(client, "dual.example.com")
	if err != nil || len(got) != 1 || got[0] != "192.0.2.7" {
		t.Fatalf("lookupAddrs = %v, %v", got, err)
	}
}

// A resolver that fails the A question for a host but answers AAAA still gives
// the host its IPv6 address.
func TestLookupAddrsAAAAWhenAFails(t *testing.T) {
	addr := fakeDNSDual(t)
	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := lookupAddrs(client, "v6ok.example.com")
	if err != nil || len(got) != 1 || got[0] != "2001:db8::2" {
		t.Fatalf("lookupAddrs = %v, %v", got, err)
	}
}
