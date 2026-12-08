package resolve

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// fakeDNS answers AAAA for v6only.example.com and nothing else (NOERROR, no
// answer), like a host that only has an IPv6 address.
func fakeDNS(t *testing.T) string {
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
	return pc.LocalAddr().String()
}

// With -nW every host is resolved, and a host with only an AAAA record is a
// real host. It must come out as a subdomain, not as a resolution error.
func TestResolutionPoolKeepsIPv6OnlyHost(t *testing.T) {
	addr := fakeDNS(t)
	client, err := dnsx.New(dnsx.Options{BaseResolvers: []string{addr}, MaxRetries: 1, Timeout: 2 * time.Second})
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
