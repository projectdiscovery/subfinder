package subscraping

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A proxy value that does not parse or has no host must stop the session. Going
// on without the proxy would send every request, and the API keys, straight to
// the sources.
func TestNewSessionRejectsUnusableProxy(t *testing.T) {
	for _, proxy := range []string{
		"127.0.0.1:8080",
		"localhost:8080",
		"127.0.0.1",
		" http://127.0.0.1:8080",
		"http://127.0.0.1:8080 ",
		" ",
		"http://",
		"http//127.0.0.1:8080",
		"user:hunter2@127.0.0.1:8080",
		"http://user:hunter2@",
		"http://user:hunter2/@127.0.0.1:8080",
		"http://user:hunter2%zz@127.0.0.1:8080",
	} {
		t.Run(proxy, func(t *testing.T) {
			session, err := NewSession("example.com", proxy, nil, 5)
			require.ErrorContains(t, err, "invalid proxy")
			require.NotContains(t, err.Error(), "hunter2")
			require.Nil(t, session)
		})
	}
}

func TestNewSessionUsesProxy(t *testing.T) {
	var proxied int
	var authorization string
	proxy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		proxied++
		authorization = r.Header.Get("Proxy-Authorization")
	}))
	defer proxy.Close()
	var direct int
	source := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct++ }))
	defer source.Close()

	address := strings.TrimPrefix(proxy.URL, "http://")
	_, port, _ := strings.Cut(address, ":")
	tests := []struct {
		name          string
		proxy         string
		direct        bool
		authorization string
	}{
		{name: "no proxy", direct: true},
		{name: "http", proxy: "http://" + address},
		{name: "upper case scheme", proxy: "HTTP://" + address},
		{name: "user and password", proxy: "http://user:pass@" + address, authorization: "Basic dXNlcjpwYXNz"},
		{name: "no scheme after slashes", proxy: "//" + address},
		{name: "unknown scheme", proxy: "htp://" + address},
		{name: "tcp scheme", proxy: "tcp://" + address},
		{name: "socks4 scheme", proxy: "socks4://" + address},
		{name: "port only", proxy: "http://:" + port},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxied, direct, authorization = 0, 0, ""
			session, err := NewSession("example.com", tt.proxy, nil, 5)
			require.NoError(t, err)
			response, err := session.Client.Get(source.URL)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			if tt.direct {
				require.Equal(t, []int{0, 1}, []int{proxied, direct})
				return
			}
			require.Equal(t, []int{1, 0}, []int{proxied, direct})
			require.Equal(t, tt.authorization, authorization)
		})
	}
}

func TestNewSessionAcceptsProxySchemes(t *testing.T) {
	for _, proxy := range []string{
		"https://proxy.example.com:8443",
		"socks5://127.0.0.1:1080",
		"socks5h://user:pass@127.0.0.1:1080",
		"SOCKS5://127.0.0.1:1080",
		"http://[::1]:8080",
	} {
		t.Run(proxy, func(t *testing.T) {
			session, err := NewSession("example.com", proxy, nil, 5)
			require.NoError(t, err)
			require.NotNil(t, session.Client.Transport.(*http.Transport).Proxy)
		})
	}
}
