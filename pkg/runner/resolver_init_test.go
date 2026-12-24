package runner

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/stretchr/testify/require"
)

func TestInitializeResolverHonorsResolverList(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	resolverFile := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolverFile, []byte("192.0.2.53\n192.0.2.54:5353\n"), 0600))

	opts := &Options{
		ProviderConfig: providerFile,
		ResolverList:   resolverFile,
	}
	r, err := NewRunner(opts)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.53:53", "192.0.2.54:5353"}, r.resolverClient.DNSClient.Options.BaseResolvers)
	require.Empty(t, opts.Resolvers)
}

func TestInitializeResolverCombinesListAndFlagsWithoutDefaults(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	resolverFile := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolverFile, []byte("192.0.2.53\n"), 0600))

	r, err := NewRunner(&Options{
		ProviderConfig: providerFile,
		ResolverList:   resolverFile,
		Resolvers:      []string{"198.51.100.10"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.53:53", "198.51.100.10:53"}, r.resolverClient.DNSClient.Options.BaseResolvers)
}

func TestInitializeResolverFallsBackToDefaultsWhenEmpty(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	r, err := NewRunner(&Options{
		ProviderConfig: providerFile,
	})
	require.NoError(t, err)
	require.Equal(t, resolve.DefaultResolvers, r.resolverClient.DNSClient.Options.BaseResolvers)
}

func TestInitializeResolverUsesDoHResolverFromList(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if r.URL.Path != "/dns-query" || err != nil || query.Unpack(body) != nil || len(query.Question) == 0 {
			http.Error(w, "not a dns query", http.StatusBadRequest)
			return
		}
		reply := new(dns.Msg)
		reply.SetReply(query)
		if question := query.Question[0]; question.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 10),
			}}
		}
		packed, err := reply.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer server.Close()

	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	resolverFile := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolverFile, []byte("doh:"+server.URL+"/dns-query\n"), 0600))

	r, err := NewRunner(&Options{
		ProviderConfig: providerFile,
		ResolverList:   resolverFile,
	})
	require.NoError(t, err)

	addresses, err := r.resolverClient.DNSClient.Lookup("www.example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.10"}, addresses)
}
