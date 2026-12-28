package subscraping

import (
	"context"
	"errors"
	"io"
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
			http.Redirect(w, r, otherHostURL(t, otherServer, "/stolen"), http.StatusFound)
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
	var statusErr *StatusCodeError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusFound, statusErr.StatusCode, "the redirect is returned, not followed")
	session.DiscardHTTPResponse(resp)
	require.Empty(t, other.get(), "the other host must not be contacted with the API key")

	// A key in the URL query is held back the same way, Referer included.
	resp, err = session.SimpleGet(ctx, originServer.URL+"/cross?key=s3cr3t")
	require.ErrorAs(t, err, &statusErr)
	session.DiscardHTTPResponse(resp)
	require.Empty(t, other.get(), "a query key must not reach the other host")

	// A request without a key still follows a redirect to another host.
	resp, err = session.SimpleGet(ctx, originServer.URL+"/cross")
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)
	require.Equal(t, []string{""}, other.get())
}

// otherHostURL is server's URL with its host name replaced by other.test,
// which routeHost sends to server.
func otherHostURL(t *testing.T, server *httptest.Server, path string) string {
	t.Helper()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	u.Host = net.JoinHostPort("other.test", u.Port())
	u.Path = path
	return u.String()
}

// A 307 to another host resends the body, so Content-Type stays with it when
// the request holds no key.
func TestCrossHostRedirectKeepsContentType(t *testing.T) {
	type seen struct{ key, contentType, body string }
	got := make(chan seen, 1)
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- seen{r.Header.Get("X-Api-Key"), r.Header.Get("Content-Type"), string(body)}
	}))
	t.Cleanup(otherServer.Close)
	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherHostURL(t, otherServer, "/moved"), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(originServer.Close)

	session, ctx := newConnectionTestSession(t)
	routeHost(t, session, "other.test", otherServer)
	headers := map[string]string{"Content-Type": "application/json"}
	resp, err := session.Post(ctx, originServer.URL+"/search", "", headers, strings.NewReader(`{"q":"x"}`))
	require.NoError(t, err)
	session.DiscardHTTPResponse(resp)
	require.Equal(t, seen{"", "application/json", `{"q":"x"}`}, <-got)
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("API.Example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
	require.True(t, isDomainOrSubdomain("api.example.com.", "api.example.com"))
	require.True(t, isDomainOrSubdomain("xn--bcher-kva.example", "bücher.example"))
	require.True(t, isDomainOrSubdomain("api.bücher.example", "xn--bcher-kva.example"))
	// a zoned IPv6 address is never a subdomain, whatever its zone says
	require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("::1%25.api.example.com", "api.example.com"))
	// the host is converted before it is lowercased: U+0130 is not "i"
	require.False(t, isDomainOrSubdomain("İ.example.com", "i.example.com"))
	require.True(t, isDomainOrSubdomain("İ.example.com", "xn--i-9bb.example.com"))
}

func TestCheckSourceRedirectRejectsHTTPSDowngrade(t *testing.T) {
	newReq := func(raw string, headers map[string]string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		require.NoError(t, err)
		names := make([]string, 0, len(headers))
		for k, v := range headers {
			r.Header.Set(k, v)
			names = append(names, k)
		}
		if len(names) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), sourceHeadersKey{}, names))
		}
		return r
	}

	t.Run("header key blocked on same-host downgrade", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("http://api.example.com/v1", nil)
		require.True(t, errors.Is(checkSourceRedirect(next, []*http.Request{first}), http.ErrUseLastResponse))
	})

	t.Run("query key blocked on subdomain downgrade", func(t *testing.T) {
		first := newReq("https://api.example.com/v1?key=s3cr3t", nil)
		next := newReq("http://sub.api.example.com/v1", nil)
		require.True(t, errors.Is(checkSourceRedirect(next, []*http.Request{first}), http.ErrUseLastResponse))
	})

	t.Run("downgrade blocked after upgrade hop", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		mid := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("http://api.example.com/v2", nil)
		require.True(t, errors.Is(checkSourceRedirect(next, []*http.Request{first, mid}), http.ErrUseLastResponse))
	})

	t.Run("same-host https redirect allowed with key", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://sub.api.example.com/v2", nil)
		require.NoError(t, checkSourceRedirect(next, []*http.Request{first}))
	})

	t.Run("http to https upgrade allowed with key", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://api.example.com/v2", nil)
		require.NoError(t, checkSourceRedirect(next, []*http.Request{first}))
	})

	t.Run("basic auth header blocked on same-host downgrade", func(t *testing.T) {
		first, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
		require.NoError(t, err)
		first.SetBasicAuth("user", "s3cr3t")
		next := newReq("http://api.example.com/v2", nil)
		require.True(t, errors.Is(checkSourceRedirect(next, []*http.Request{first}), http.ErrUseLastResponse))
	})

	t.Run("downgrade blocked on four-hop chain", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		hop2 := newReq("https://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		hop3 := newReq("http://api.example.com/v3", nil)
		next := newReq("http://api.example.com/v4", nil)
		require.True(t, errors.Is(checkSourceRedirect(next, []*http.Request{first, hop2, hop3}), http.ErrUseLastResponse))
	})

	t.Run("anonymous downgrade still allowed", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", nil)
		next := newReq("http://api.example.com/v2", nil)
		require.NoError(t, checkSourceRedirect(next, []*http.Request{first}))
	})
}
