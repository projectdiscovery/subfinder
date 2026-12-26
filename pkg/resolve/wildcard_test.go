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

// probeServer answers every A query with 10.0.0.1, except that the random probe
// names (their first label has 20 characters) get the response codes in rcodes
// first, one code per name. It returns its address.
func probeServer(t *testing.T, rcodes ...int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	codes := make(map[string]int)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)

		mu.Lock()
		code, seen := codes[name]
		if !seen && strings.Index(name, ".") == 20 {
			if len(rcodes) > 0 {
				code, rcodes = rcodes[0], rcodes[1:]
			}
			codes[name] = code
		}
		mu.Unlock()

		response.Rcode = code
		if code == dns.RcodeSuccess && question.Qtype == dns.TypeA {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
				A:   net.IPv4(10, 0, 0, 1),
			})
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// A wildcard domain is recognized as long as one of the probes gets an answer.
func TestInitWildcardsSurvivesFailedProbes(t *testing.T) {
	const ok, fail = dns.RcodeSuccess, dns.RcodeServerFailure
	for _, rcodes := range [][]int{
		{ok, ok, ok}, {fail, ok, ok}, {ok, fail, ok}, {ok, ok, fail},
		{fail, fail, ok}, {fail, ok, fail}, {ok, fail, fail},
	} {
		client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{probeServer(t, rcodes...)}, MaxRetries: 1})
		require.NoError(t, err)
		resolver := New()
		resolver.DNSClient = client
		pool := resolver.NewResolutionPool(1, true)

		require.NoError(t, pool.InitWildcards("example.test"), "probe results %v", rcodes)
		require.Contains(t, pool.wildcardIPs, "10.0.0.1", "probe results %v", rcodes)
		close(pool.Tasks)
	}
}

func TestInitWildcardsNormalDomain(t *testing.T) {
	const missing = dns.RcodeNameError
	client, err := NewDNSClient(dnsx.Options{BaseResolvers: []string{probeServer(t, missing, missing, missing)}, MaxRetries: 1})
	require.NoError(t, err)
	resolver := New()
	resolver.DNSClient = client
	pool := resolver.NewResolutionPool(1, true)

	require.ErrorContains(t, pool.InitWildcards("example.test"), "is not a wildcard domain")
	require.Empty(t, pool.wildcardIPs)
	close(pool.Tasks)
}
