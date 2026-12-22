package subscraping

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// routeHosts makes the session dial a test server for each host name.
func routeHosts(t *testing.T, session *Session, hosts map[string]*httptest.Server) {
	t.Helper()
	transport, ok := session.Client.Transport.(*http.Transport)
	require.True(t, ok)
	addrs := make(map[string]string, len(hosts))
	for host, server := range hosts {
		addrs[host+":"] = server.Listener.Addr().String()
	}
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		for prefix, addr := range addrs {
			if strings.HasPrefix(target, prefix) {
				target = addr
				break
			}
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

type seenRequestHeaders struct {
	mu   sync.Mutex
	seen http.Header
}

func (s *seenRequestHeaders) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = r.Header.Clone()
}

func (s *seenRequestHeaders) get() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen.Clone()
}

// A cross-host redirect drops the source API key and the referer that carries
// a query-string key, while standard request headers and the body media type
// stay as before.
func TestCrossHostRedirectDropsKeyAndKeepsStandardHeaders(t *testing.T) {
	var other seenRequestHeaders
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.add(r)
	}))
	t.Cleanup(otherServer.Close)
	otherURL, err := url.Parse(otherServer.URL)
	require.NoError(t, err)
	target := "http://" + net.JoinHostPort("other.test", otherURL.Port()) + "/stolen"

	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(originServer.Close)

	session, ctx := newConnectionTestSession(t)
	routeHost(t, session, "other.test", otherServer)
	headers := map[string]string{
		"X-API-Key":    "s3cr3t",
		"Accept":       "application/json",
		"Content-Type": "application/json",
		"User-Agent":   "subfinder",
	}
	resp, err := session.Post(ctx, originServer.URL+"/cross?key=querysecret", "", headers, strings.NewReader(`{"domain":"example.com"}`))
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)

	got := other.get()
	require.Empty(t, got.Get("X-API-Key"), "the other host must not receive the API key")
	require.NotContains(t, got.Get("Referer"), "querysecret", "the other host must not receive a query-string key through Referer")
	require.Equal(t, "application/json", got.Get("Accept"))
	require.Equal(t, "application/json", got.Get("Content-Type"))
	require.Equal(t, "subfinder", got.Get("User-Agent"))
}

// A redirect to a subdomain of the request host keeps the source headers.
func TestSubdomainRedirectKeepsSourceHeaders(t *testing.T) {
	var origin seenHeaders
	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.add(r)
		if strings.HasPrefix(r.Host, "api.origin.test") {
			return
		}
		_, port, err := net.SplitHostPort(r.Host)
		require.NoError(t, err)
		http.Redirect(w, r, "http://"+net.JoinHostPort("api.origin.test", port)+"/done", http.StatusFound)
	}))
	t.Cleanup(originServer.Close)

	session, ctx := newConnectionTestSession(t)
	routeHosts(t, session, map[string]*httptest.Server{
		"origin.test":     originServer,
		"api.origin.test": originServer,
	})
	originURL, err := url.Parse(originServer.URL)
	require.NoError(t, err)
	start := "http://" + net.JoinHostPort("origin.test", originURL.Port()) + "/start"
	resp, err := session.Get(ctx, start, "", map[string]string{"X-API-Key": "s3cr3t"})
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)
	require.Equal(t, []string{"s3cr3t", "s3cr3t"}, origin.get(), "a subdomain redirect keeps the header")
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("API.Example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("api.example.com.", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com."))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
}
