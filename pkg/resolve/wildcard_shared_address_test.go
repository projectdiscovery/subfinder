package resolve

import (
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/stretchr/testify/require"
)

// wildcardServer answers the random probe names with the wildcard address, and
// each known host with the addresses listed for it. It returns its address.
func wildcardServer(t *testing.T, hosts map[string][]string, wildcard string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)

		mu.Lock()
		addresses, known := hosts[name]
		mu.Unlock()
		if !known {
			addresses = []string{wildcard}
		}

		if question.Qtype == dns.TypeA {
			for _, address := range addresses {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
					A:   net.ParseIP(address).To4(),
				})
			}
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// A host whose answer includes one address that the wildcard also answers with
// is not wildcard noise: it has an address of its own, and dropping it loses a
// real subdomain. Only a host that answers with nothing but wildcard addresses
// is the wildcard's own answer.
func TestAHostWithAnAddressOfItsOwnSurvivesTheWildcardFilter(t *testing.T) {
	const wildcard = "10.0.0.1"
	address := wildcardServer(t, map[string][]string{
		// a real host behind the same edge as the wildcard
		"www.example.test.": {wildcard, "192.0.2.7"},
		// a real host with no wildcard address at all
		"api.example.test.": {"192.0.2.8"},
	}, wildcard)

	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{address}, MaxRetries: 1})
	require.NoError(t, err)
	resolver := New()
	resolver.DNSClient = client
	pool := resolver.NewResolutionPool(2, true)
	require.NoError(t, pool.InitWildcards("example.test"))
	require.Contains(t, pool.wildcardIPs, wildcard)

	go func() {
		pool.Tasks <- HostEntry{Domain: "example.test", Host: "www.example.test", Source: "test"}
		pool.Tasks <- HostEntry{Domain: "example.test", Host: "api.example.test", Source: "test"}
		close(pool.Tasks)
	}()

	found := map[string]string{}
	for result := range pool.Results {
		if result.Type == Subdomain {
			found[result.Host] = result.IP
		}
	}
	require.Equal(t, "192.0.2.8", found["api.example.test"], "a host with no wildcard address is kept")
	require.Equal(t, "192.0.2.7", found["www.example.test"], "a host with an address of its own is kept, and it reports that address rather than the shared edge")
}

// A host that answers with nothing but the wildcard's address is the wildcard
// answering, and is dropped.
func TestAHostOfOnlyWildcardAddressesIsDropped(t *testing.T) {
	const wildcard = "10.0.0.1"
	address := wildcardServer(t, map[string][]string{
		"noise.example.test.": {wildcard},
		"api.example.test.":   {"192.0.2.8"},
	}, wildcard)

	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{address}, MaxRetries: 1})
	require.NoError(t, err)
	resolver := New()
	resolver.DNSClient = client
	pool := resolver.NewResolutionPool(2, true)
	require.NoError(t, pool.InitWildcards("example.test"))

	go func() {
		pool.Tasks <- HostEntry{Domain: "example.test", Host: "noise.example.test", Source: "test"}
		pool.Tasks <- HostEntry{Domain: "example.test", Host: "api.example.test", Source: "test"}
		close(pool.Tasks)
	}()

	found := map[string]string{}
	for result := range pool.Results {
		if result.Type == Subdomain {
			found[result.Host] = result.IP
		}
	}
	require.NotContains(t, found, "noise.example.test", "the wildcard's own answer is dropped")
	require.Equal(t, "192.0.2.8", found["api.example.test"])
}
