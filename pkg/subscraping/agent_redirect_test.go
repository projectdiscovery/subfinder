package subscraping

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// routeHost makes the session dial the given test server for host, so a
// redirect can change the host name without the system resolver.
func routeHost(t *testing.T, session *Session, host string, server *httptest.Server) {
	t.Helper()
	transport, ok := session.Client.Transport.(*http.Transport)
	require.True(t, ok)
	addr := server.Listener.Addr().String()
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if strings.HasPrefix(target, host+":") {
			target = addr
		}
		return dialer.DialContext(ctx, network, target)
	}
}

type seenHeaders struct {
	mu   sync.Mutex
	keys []string
}

func (s *seenHeaders) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, r.Header.Get("X-Api-Key"))
}

func (s *seenHeaders) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// A source's API key header follows a redirect only to the same host or a
// subdomain of it, never to another host.
func TestSourceHeadersStayOnTheRequestHost(t *testing.T) {
	var other seenHeaders
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.add(r)
	}))
	t.Cleanup(otherServer.Close)

	var origin seenHeaders
	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.add(r)
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, "http://other.test"+strings.TrimPrefix(otherServer.URL, "http://127.0.0.1")+"/stolen", http.StatusFound)
		}
	}))
	t.Cleanup(originServer.Close)

	session, ctx := newConnectionTestSession(t)
	routeHost(t, session, "other.test", otherServer)
	headers := map[string]string{"X-API-Key": "s3cr3t"}

	resp, err := session.Get(ctx, originServer.URL+"/same", "", headers)
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)
	require.Equal(t, []string{"s3cr3t", "s3cr3t"}, origin.get(), "a same-host redirect keeps the header")

	resp, err = session.Get(ctx, originServer.URL+"/cross", "", headers)
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)
	require.Equal(t, []string{""}, other.get(), "the other host must not receive the API key")
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("API.Example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
}
