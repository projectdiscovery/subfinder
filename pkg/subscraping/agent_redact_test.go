package subscraping

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger/levels"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAPIKey = "s3cr3t-k3y-value"

func TestRedactQueryCredentials(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "whoisxmlapi apiKey",
			in:   "https://subdomains.whoisxmlapi.com/api/v1?apiKey=" + testAPIKey + "&domainName=example.com",
			want: "https://subdomains.whoisxmlapi.com/api/v1?apiKey=redacted&domainName=example.com",
		},
		{
			name: "key after other parameters",
			in:   "https://api.shodan.io/dns/domain/example.com?key=" + testAPIKey + "&page=2",
			want: "https://api.shodan.io/dns/domain/example.com?key=redacted&page=2",
		},
		{
			name: "lowercase apikey",
			in:   "https://api.hackertarget.com/hostsearch/?q=example.com&apikey=" + testAPIKey,
			want: "https://api.hackertarget.com/hostsearch/?q=example.com&apikey=redacted",
		},
		{
			name: "fofa keeps email and query order",
			in:   "https://fofa.info/api/v1/search/all?full=true&email=a@b.c&key=" + testAPIKey + "&qbase64=ZG9tYWlu",
			want: "https://fofa.info/api/v1/search/all?full=true&email=a@b.c&key=redacted&qbase64=ZG9tYWlu",
		},
		{
			name: "escaped parameter name",
			in:   "https://example.com/api?api%5Fkey=" + testAPIKey,
			want: "https://example.com/api?api%5Fkey=redacted",
		},
		{
			name: "token and fragment",
			in:   "https://example.com/api?token=" + testAPIKey + "#part",
			want: "https://example.com/api?token=redacted#part",
		},
		{
			name: "no credentials",
			in:   "https://crt.sh/?q=%25.example.com&output=json",
			want: "https://crt.sh/?q=%25.example.com&output=json",
		},
		{
			name: "no query",
			in:   "https://example.com/api/v1/example.com",
			want: "https://example.com/api/v1/example.com",
		},
		{
			name: "question mark only inside the fragment",
			in:   "https://example.test/path#section?key=" + testAPIKey,
			want: "https://example.test/path#section?key=" + testAPIKey,
		},
		{
			name: "parameter that only ends in key",
			in:   "https://example.com/api?sortkey=name",
			want: "https://example.com/api?sortkey=name",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, redactQueryCredentials(tt.in))
		})
	}
}

// TestHTTPRequestWrapper_RedactsKeyOnFailedRequest covers the case in the
// issue: a source that sends its key in the query string gets a non-200
// response, and neither the error nor the debug line may contain the key.
func TestHTTPRequestWrapper_RedactsKeyOnFailedRequest(t *testing.T) {
	logs := setTestLogLevel(t, levels.LevelDebug)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	}))
	defer server.Close()

	session, ctx := newConnectionTestSession(t)
	resp, err := session.SimpleGet(ctx, server.URL+"/api/v1?apiKey="+testAPIKey+"&domainName=example.com")
	require.NotNil(t, resp)
	defer session.DiscardHTTPResponse(resp)

	var statusErr *StatusCodeError
	require.ErrorAs(t, err, &statusErr)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "apiKey=redacted&domainName=example.com")
	assert.NotContains(t, logs.combined(), testAPIKey)
	assert.Contains(t, logs.combined(), "apiKey=redacted")
}

// TestHTTPRequestWrapper_RedactsKeyInFailedResponseBody checks that a failed
// response body echoing the key is masked before the debug log prints it, and
// that the body handed back to the source stays untouched.
func TestHTTPRequestWrapper_RedactsKeyInFailedResponseBody(t *testing.T) {
	tests := []struct {
		name     string
		rawURL   string
		body     string
		redact   func(string) string
		wantBody string
	}{
		{
			name:     "default apiKey",
			rawURL:   "https://api.shodan.io/dns/domain/example.com?key=" + testAPIKey,
			body:     `{"error":"invalid apiKey ` + testAPIKey + `"}`,
			wantBody: `{"error":"invalid apiKey redacted"}`,
		},
		{
			name:     "source redactor k",
			rawURL:   "https://2.intelx.io/phonebook/search?k=" + testAPIKey,
			body:     `{"error":"bad k=` + testAPIKey + `"}`,
			redact:   func(raw string) string { return RedactQueryParam(raw, "k") },
			wantBody: `{"error":"bad k=redacted"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := setTestLogLevel(t, levels.LevelDebug)
			body := tt.body
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     http.Header{},
				}, nil
			})}
			req, err := http.NewRequest(http.MethodGet, tt.rawURL, nil)
			require.NoError(t, err)

			resp, err := httpRequestWrapper(client, req, 0, tt.redact)
			require.NotNil(t, resp)
			defer func() { _ = resp.Body.Close() }()

			var statusErr *StatusCodeError
			require.ErrorAs(t, err, &statusErr)
			assert.NotContains(t, err.Error(), testAPIKey)
			assert.NotContains(t, logs.combined(), testAPIKey)
			assert.Contains(t, logs.combined(), tt.wantBody)

			restored, readErr := io.ReadAll(resp.Body)
			require.NoError(t, readErr)
			assert.Equal(t, body, string(restored))
		})
	}
}

// TestHTTPRequestWrapper_RedactsKeyOnTransportError checks the error returned
// when the request never gets a response, which also carries the URL.
func TestHTTPRequestWrapper_RedactsKeyOnTransportError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	req, err := http.NewRequest(http.MethodGet, "https://api.c99.nl/subdomainfinder?key="+testAPIKey+"&domain=example.com&json", nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)

	var urlErr *url.Error
	require.ErrorAs(t, err, &urlErr)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, urlErr.URL, "key=redacted&domain=example.com&json")
}

// TestHTTPRequestWrapper_SourceRedactorStillRuns keeps the per-source hook
// working on top of the default redaction.
func TestHTTPRequestWrapper_SourceRedactorStillRuns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/user/"+testAPIKey+"?key="+testAPIKey, nil)
	require.NoError(t, err)

	maskPath := func(raw string) string {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return raw
		}
		u.Path = "/v1/user/redacted"
		return u.String()
	}
	resp, err := httpRequestWrapper(server.Client(), req, 0, maskPath)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()

	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "/v1/user/redacted?key=redacted")
}

// TestHTTPRequestWrapper_RedactsKeyInWrappedError covers a transport error
// whose own text repeats the URL, such as a bad Location header on a
// redirect. The key must not survive there either.
func TestHTTPRequestWrapper_RedactsKeyInWrappedError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("failed to parse Location header %q", "/%zz?"+req.URL.RawQuery)
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?apiKey="+testAPIKey+"&domain=example.com", nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "apiKey=redacted")
}

// TestHTTPRequestWrapper_WrappedErrorKeepsTimeout makes sure redacting the
// message does not hide that the request timed out.
func TestHTTPRequestWrapper_WrappedErrorKeepsTimeout(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, timeoutError{msg: "timeout calling " + req.URL.String()}
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?key="+testAPIKey, nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)

	var urlErr *url.Error
	require.ErrorAs(t, err, &urlErr)
	assert.True(t, urlErr.Timeout())
	var timeout timeoutError
	assert.ErrorAs(t, err, &timeout)
}

type timeoutError struct{ msg string }

func (e timeoutError) Error() string { return e.msg }

func (e timeoutError) Timeout() bool { return true }

func TestHTTPRequest_RedactsKeyWhenURLIsInvalid(t *testing.T) {
	// A key read from a CRLF .env file keeps its trailing \r, which makes
	// url.Parse fail and echo the whole URL in its error.
	s := &Session{}

	_, err := s.SimpleGet(context.Background(), "https://example.test/api?apikey="+testAPIKey+"\r")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "apikey=redacted")
}

// TestHTTPRequestWrapper_RedactsKeyInWrappedErrorOtherSpelling covers a
// wrapped error that repeats the key with different percent escapes, so an
// exact match on the original value would miss it.
func TestHTTPRequestWrapper_RedactsKeyInWrappedErrorOtherSpelling(t *testing.T) {
	reencoded := "%" + fmt.Sprintf("%02x", testAPIKey[0]) + testAPIKey[1:]
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("failed to parse Location header %q", "/%zz?apiKey="+reencoded)
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?apiKey="+testAPIKey, nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey[1:])
	assert.Contains(t, err.Error(), "apiKey=redacted")
}

// TestHTTPRequestWrapper_RedactsMalformedValueInWrappedError covers a key
// value that url.ParseQuery rejects. It must still be masked when a wrapped
// error repeats it without the rest of the URL.
func TestHTTPRequestWrapper_RedactsMalformedValueInWrappedError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("upstream rejected query %s", req.URL.RawQuery)
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?apiKey="+testAPIKey+";tail&domain=example.com", nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "domain=example.com")
}

// TestHTTPRequestWrapper_SourceRedactorRunsOnWrappedError makes sure a source
// redactor, such as the one IntelX registers for k, also masks a URL that a
// wrapped error quotes.
func TestHTTPRequestWrapper_SourceRedactorRunsOnWrappedError(t *testing.T) {
	reencoded := "%" + fmt.Sprintf("%02X", testAPIKey[0]) + testAPIKey[1:]
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("failed to parse Location header %q", "/%zz?k="+reencoded)
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/search?k="+testAPIKey, nil)
	require.NoError(t, err)

	redactK := func(rawURL string) string { return RedactQueryParam(rawURL, "k") }
	_, err = httpRequestWrapper(client, req, 0, redactK)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey[1:])
	assert.Contains(t, err.Error(), "k=redacted")
}

func TestRedactQueryParam(t *testing.T) {
	assert.Equal(t, "https://example.test/?K=redacted&id=1", RedactQueryParam("https://example.test/?K="+testAPIKey+"&id=1", "k"))
	assert.Equal(t, "https://%zz/?k=redacted", RedactQueryParam("https://%zz/?k="+testAPIKey, "k"))
	assert.Equal(t, "https://example.test/?key="+testAPIKey, RedactQueryParam("https://example.test/?key="+testAPIKey, "k"))
}

// TestHTTPRequestWrapper_WrappedErrorStaysBounded covers a redirect whose
// Location carries the key plus many malformed pairs. A source redactor that
// re-encodes the query drops those pairs, and the error text must not grow
// from masking them.
func TestHTTPRequestWrapper_WrappedErrorStaysBounded(t *testing.T) {
	rawURL := "https://example.test/v1/whois?apiKey=" + testAPIKey + strings.Repeat("&%zz=e", 20)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unsupported protocol scheme %q for %s", "ftp", rawURL)
	})}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	require.NoError(t, err)

	// Re-encodes the query like the WhoisFreaks redactor does, which drops
	// pairs with a malformed name.
	reencode := func(raw string) string {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return raw
		}
		query := u.Query()
		if !query.Has("apiKey") {
			return raw
		}
		query.Set("apiKey", "redacted")
		u.RawQuery = query.Encode()
		return u.String()
	}

	_, err = httpRequestWrapper(client, req, 0, reencode)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "apiKey=redacted")
	assert.Less(t, len(err.Error()), 4*len(rawURL)+200, "error text grew: %d bytes", len(err.Error()))
}

// TestHTTPRequestWrapper_RedactsCanonicalEscapedKey covers a wrapped error
// that repeats the key in its canonical escaped spelling with no query
// around it.
func TestHTTPRequestWrapper_RedactsCanonicalEscapedKey(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("failed to parse Location header %q", "/%zz/s3cret%2Fkey")
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?apiKey=s3cr%65t%2fkey", nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "s3cret%2Fkey")
	assert.NotContains(t, err.Error(), "s3cret/key")
}

// TestHTTPRequestWrapper_LargeLocationHeaderStaysBounded checks that a large
// 302 Location header whose query holds many distinct credential values does
// not amplify into hundreds of MB of allocations while redacting the failed
// redirect error.
func TestHTTPRequestWrapper_LargeLocationHeaderStaysBounded(t *testing.T) {
	const targetHeaderSize = 1015 * 1024

	var b strings.Builder
	b.WriteString("https://example.test/target?token=")
	const hex = "0123456789ABCDEF"
	for i := 0; i < 256; i++ {
		b.WriteByte('%')
		b.WriteByte(hex[i>>4])
		b.WriteByte(hex[i&15])
	}
	b.WriteString("&")

	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	prefix := 0
	for {
		p := make([]byte, 3)
		x := prefix
		for j := range p {
			p[j] = alphabet[x%len(alphabet)]
			x /= len(alphabet)
		}
		pair := "key=" + string(p) + "a&key=" + string(p) + "b&"
		if b.Len()+len(pair) > targetHeaderSize {
			break
		}
		b.WriteString(pair)
		prefix++
	}
	location := b.String()

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/start" {
			return nil, io.ErrUnexpectedEOF
		}
		header := make(http.Header)
		header.Set("Location", location)
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     header,
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/start", nil)
	require.NoError(t, err)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = httpRequestWrapper(client, req, 0)
	runtime.ReadMemStats(&after)
	require.Error(t, err)

	const limit = 64 << 20
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(limit),
		"redacting a %d-byte Location header allocated %d bytes (%.1f MiB)",
		len(location), allocated, float64(allocated)/(1<<20))
}

type temporaryError struct{ msg string }

func (e temporaryError) Error() string { return e.msg }

func (e temporaryError) Temporary() bool { return true }

// TestHTTPRequestWrapper_WrappedErrorKeepsTemporary makes sure redacting the
// message does not hide that the error was temporary.
func TestHTTPRequestWrapper_WrappedErrorKeepsTemporary(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, temporaryError{msg: "temporary failure calling " + req.URL.String()}
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api?key="+testAPIKey, nil)
	require.NoError(t, err)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)

	var urlErr *url.Error
	require.ErrorAs(t, err, &urlErr)
	assert.True(t, urlErr.Temporary()) //nolint:staticcheck // Temporary is deprecated but still forwarded
}

// TestHTTPRequestWrapper_RedactsHeaderSecretsInFailedResponseBody verifies that
// secrets sent in authentication headers are masked when a non-200 response
// echoes them into the debug log, while leaving the returned body intact.
func TestHTTPRequestWrapper_RedactsHeaderSecretsInFailedResponseBody(t *testing.T) {
	const basicUser = "acct-user"
	const basicPass = "b4s1c-s3cr3t-pass"
	basicRaw := basicUser + ":" + basicPass
	basicEncoded := "Basic " + "YWNjdC11c2VyOmI0czFjLXMzY3IzdC1wYXNz"

	tests := []struct {
		name     string
		header   string
		value    string
		body     string
		leaks    []string
		wantBody string
	}{
		{
			name:     "bearer authorization",
			header:   "Authorization",
			value:    "Bearer " + testAPIKey,
			body:     `{"error":"rejected Bearer ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"error":"rejected redacted"}`,
		},
		{
			name:     "github token authorization",
			header:   "Authorization",
			value:    "token " + testAPIKey,
			body:     `{"message":"bad credentials: ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"bad credentials: redacted"}`,
		},
		{
			name:     "raw authorization (chaos)",
			header:   "Authorization",
			value:    testAPIKey,
			body:     `{"error":"invalid key ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"error":"invalid key redacted"}`,
		},
		{
			name:     "basic authorization decoded password",
			header:   "Authorization",
			value:    basicEncoded,
			body:     `{"error":"denied for ` + basicRaw + `"}`,
			leaks:    []string{basicPass, basicRaw, "YWNjdC11c2VyOmI0czFjLXMzY3IzdC1wYXNz"},
			wantBody: `{"error":"denied for redacted"}`,
		},
		{
			name:     "X-API-Key header",
			header:   "X-API-Key",
			value:    testAPIKey,
			body:     `{"error":"invalid key ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"error":"invalid key redacted"}`,
		},
		{
			name:     "PRIVATE-TOKEN header (gitlab)",
			header:   "PRIVATE-TOKEN",
			value:    testAPIKey,
			body:     `{"message":"invalid token ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"invalid token redacted"}`,
		},
		{
			name:     "X-QuakeToken header",
			header:   "X-QuakeToken",
			value:    testAPIKey,
			body:     `{"message":"bad ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"bad redacted"}`,
		},
		{
			name:     "X-BLOBR-KEY header",
			header:   "X-BLOBR-KEY",
			value:    testAPIKey,
			body:     `{"message":"bad ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"bad redacted"}`,
		},
		{
			name:     "X-API-Access header (dnsrepo)",
			header:   "X-API-Access",
			value:    testAPIKey,
			body:     `{"message":"bad ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"bad redacted"}`,
		},
		{
			name:     "non-canonical lowercase header key",
			header:   "x-apikey",
			value:    testAPIKey,
			body:     `{"message":"bad ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"message":"bad redacted"}`,
		},
		{
			name:     "cookie session value",
			header:   "Cookie",
			value:    "a=1; session=" + testAPIKey,
			body:     `{"error":"expired ` + testAPIKey + `"}`,
			leaks:    []string{testAPIKey},
			wantBody: `{"error":"expired redacted"}`,
		},
		{
			name:     "basic authorization short password under four chars",
			header:   "Authorization",
			value:    "Basic YWNjdC11c2VyOmFiYw==",
			body:     `{"error":"invalid password abc"}`,
			leaks:    []string{"abc", "acct-user:abc", "YWNjdC11c2VyOmFiYw=="},
			wantBody: `{"error":"invalid password redacted"}`,
		},
		{
			name:     "basic authorization json-escaped password",
			header:   "Authorization",
			value:    "Basic YWNjdC11c2VyOnA0c3Mid29yZA==",
			body:     `{"error":"invalid password p4ss\"word"}`,
			leaks:    []string{`p4ss"word`, `p4ss"word`, "YWNjdC11c2VyOnA0c3Mid29yZA=="},
			wantBody: `{"error":"invalid password redacted"}`,
		},
		{
			name:     "non-secret organization header stays visible",
			header:   "X-Organization-ID",
			value:    "org-12345",
			body:     `{"error":"unknown org org-12345"}`,
			leaks:    nil,
			wantBody: `{"error":"unknown org org-12345"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := setTestLogLevel(t, levels.LevelDebug)
			body := tt.body
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     http.Header{},
				}, nil
			})}
			req, err := http.NewRequest(http.MethodGet, "https://example.test/api/v1/domain", nil)
			require.NoError(t, err)
			if tt.header == "x-apikey" {
				req.Header[tt.header] = []string{tt.value}
			} else {
				req.Header.Set(tt.header, tt.value)
			}

			resp, err := httpRequestWrapper(client, req, 0)
			require.NotNil(t, resp)
			defer func() { _ = resp.Body.Close() }()

			var statusErr *StatusCodeError
			require.ErrorAs(t, err, &statusErr)
			for _, leak := range tt.leaks {
				assert.NotContains(t, err.Error(), leak)
				assert.NotContains(t, logs.combined(), leak)
			}
			assert.Contains(t, logs.combined(), tt.wantBody)

			restored, readErr := io.ReadAll(resp.Body)
			require.NoError(t, readErr)
			assert.Equal(t, body, string(restored))
		})
	}
}

// TestHTTPRequestWrapper_RedactsHeaderSecretOnTransportError checks that a
// transport error echoing an authentication header value is redacted while
// keeping Wrapped error helpers intact.
func TestHTTPRequestWrapper_RedactsHeaderSecretOnTransportError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("upstream rejected Authorization: " + req.Header.Get("Authorization"))
	})}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/api", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)

	_, err = httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testAPIKey)
	assert.Contains(t, err.Error(), "Authorization: redacted")
}

func TestRedactHTTPError_MasksHeaderSecretInURLPath(t *testing.T) {
	headers := http.Header{}
	headers.Set("X-API-Key", testAPIKey)
	orig := &url.Error{
		Op:  "Get",
		URL: "https://example.test/" + testAPIKey,
		Err: errors.New("rejected header " + testAPIKey),
	}
	redacted := redactHTTPError(orig, nil, headers)
	require.Error(t, redacted)
	assert.NotContains(t, redacted.Error(), testAPIKey)
	assert.Contains(t, redacted.Error(), "https://example.test/redacted")
}

func TestSecretHeaderValues_QuotedCookieAndJSONEscapes(t *testing.T) {
	// Quoted cookie echoed without quotes.
	hCookie := http.Header{}
	hCookie.Set("Cookie", `session="`+testAPIKey+`"`)
	secrets := secretHeaderValues(hCookie)
	assert.Equal(t, `{"error":"expired redacted"}`, redactSecretsIn(`{"error":"expired `+testAPIKey+`"}`, secrets))

	// Short non-secret cookies remain untouched so common flags do not corrupt error text.
	hShortCookie := http.Header{}
	hShortCookie.Set("Cookie", "lang=en; v=1; s=abc")
	assert.Empty(t, secretHeaderValues(hShortCookie))

	// Header credentials with quotes, backslashes, and HTML characters under both
	// json.Marshal escaping and SetEscapeHTML(false).
	rawCred := `p"a\b&c<d`
	marshalEscaped, err := json.Marshal(rawCred)
	require.NoError(t, err)
	marshalBody := string(marshalEscaped[1 : len(marshalEscaped)-1])
	noHTMLBody := `p\"a\\b&c<d`

	cases := []struct {
		name  string
		key   string
		value string
	}{
		{"x-api-key", "X-API-Key", rawCred},
		{"bearer", "Authorization", "Bearer " + rawCred},
		{"token", "Authorization", "Token " + rawCred},
		{"basic", "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+rawCred))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set(tc.key, tc.value)
			s := secretHeaderValues(h)
			assert.NotContains(t, redactSecretsIn(marshalBody, s), marshalBody)
			assert.NotContains(t, redactSecretsIn(noHTMLBody, s), noHTMLBody)
		})
	}
}

func TestSecretHeaderValues_RawAuthEscapedAndCookiesDoNotEvictQuery(t *testing.T) {
	// Raw Authorization credential (e.g., Chaos) with reserved URL characters.
	rawAuth := "opaque/key+value"
	escapedAuth := url.QueryEscape(rawAuth)
	hAuth := http.Header{}
	hAuth.Set("Authorization", rawAuth)
	sAuth := secretHeaderValues(hAuth)
	assert.NotContains(t, redactSecretsIn("bad key="+escapedAuth, sAuth), escapedAuth)

	// 16 quoted cookies (64 variant spellings) must not displace a query credential.
	hCookies := http.Header{}
	parts := make([]string, 0, 16)
	for i := range 16 {
		parts = append(parts, fmt.Sprintf(`c%d="opaque-cookie-%02d-value"`, i, i))
	}
	hCookies.Set("Cookie", strings.Join(parts, "; "))
	origURL := "https://example.test/api?key=" + testAPIKey
	redactedURL := redactURLString(origURL, nil)
	merged := mergeSecrets(secretHeaderValues(hCookies), secretQueryValues(origURL, redactedURL))
	assert.Equal(t, "query=redacted", redactSecretsIn("query="+testAPIKey, merged))
}

func TestRedactSecretsIn_HeaderKeptAlongsideMaxQuerySecrets(t *testing.T) {
	headerSecret := "hdr-short"
	headers := http.Header{}
	headers.Set("X-API-Key", headerSecret)
	var b strings.Builder
	b.WriteString("https://example.test/api?")
	for i := range maxSecretReplacements {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "apikey%d=long-query-secret-value-%02d", i, i)
	}
	origURL := b.String()
	redactedURL := redactURLString(origURL, nil)
	merged := mergeSecrets(secretHeaderValues(headers), secretQueryValues(origURL, redactedURL))
	var body strings.Builder
	body.WriteString(headerSecret)
	for _, s := range merged {
		body.WriteByte(' ')
		body.WriteString(s)
	}
	assert.NotContains(t, redactSecretsIn(body.String(), merged), headerSecret)
}
