package subscraping

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testMaxResponseBodySize int64 = 64 * 1024 // 64KB — small enough for fast tests

// trackedBody records whether Close was called, so we can prove the size cap
// wrapper still closes the underlying body (no connection/body leak).
type trackedBody struct {
	io.Reader
	closed bool
}

func (t *trackedBody) Close() error {
	t.closed = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type captureLogWriter struct {
	mu      sync.Mutex
	entries []string
}

func (w *captureLogWriter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.entries = append(w.entries, string(data))
}

func (w *captureLogWriter) combined() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.entries, "\n")
}

func setTestLogLevel(t *testing.T, level levels.Level) *captureLogWriter {
	t.Helper()
	w := &captureLogWriter{}
	gologger.DefaultLogger.SetWriter(w)
	gologger.DefaultLogger.SetMaxLevel(level)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})
	return w
}

// TestLimitResponseBody_CapsOversizedBody verifies the central cap truncates a
// body larger than maxSize while still delegating Close to the original body.
func TestLimitResponseBody_CapsOversizedBody(t *testing.T) {
	orig := &trackedBody{Reader: newInfiniteReader()}
	resp := &http.Response{Body: orig}

	LimitResponseBody(resp, testMaxResponseBodySize)

	// Reading everything from the (now capped) body must stop at the limit
	// rather than streaming forever.
	n, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	assert.Equal(t, testMaxResponseBodySize, n, "body must be truncated to the cap")

	require.NoError(t, resp.Body.Close())
	assert.True(t, orig.closed, "Close must propagate to the original body (no leak)")
}

// TestLimitResponseBody_SmallBodyUntouched verifies that a legitimate small
// body is passed through unchanged when a cap is set.
func TestLimitResponseBody_SmallBodyUntouched(t *testing.T) {
	const payload = "sub1.example.com\nsub2.example.com\n"
	orig := &trackedBody{Reader: newStringReader(payload)}
	resp := &http.Response{Body: orig}

	LimitResponseBody(resp, testMaxResponseBodySize)

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, payload, string(data))

	require.NoError(t, resp.Body.Close())
	assert.True(t, orig.closed)
}

// TestLimitResponseBody_ZeroIsUnlimited verifies that maxSize <= 0 leaves the
// body uncapped (default product behavior).
func TestLimitResponseBody_ZeroIsUnlimited(t *testing.T) {
	const payload = "sub1.example.com\n"
	orig := &trackedBody{Reader: newStringReader(payload)}
	resp := &http.Response{Body: orig}

	LimitResponseBody(resp, 0)

	// Body must be the original closer (not wrapped).
	require.Equal(t, orig, resp.Body)

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, payload, string(data))
}

// TestLimitResponseBody_NilSafe verifies the helper tolerates a nil response or
// nil body without panicking.
func TestLimitResponseBody_NilSafe(t *testing.T) {
	assert.NotPanics(t, func() { LimitResponseBody(nil, testMaxResponseBodySize) })
	assert.NotPanics(t, func() { LimitResponseBody(&http.Response{}, testMaxResponseBodySize) })
}

// TestHTTPRequestWrapper_CapsResponseBody exercises the full session path
// (client.Do -> httpRequestWrapper) and proves the returned response body is
// bounded when a positive limit is configured.
func TestHTTPRequestWrapper_CapsResponseBody(t *testing.T) {
	const overflow = 4096
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		buf := make([]byte, 1024)
		remaining := int(testMaxResponseBodySize) + overflow
		for remaining > 0 {
			chunk := len(buf)
			if remaining < chunk {
				chunk = remaining
			}
			nw, werr := w.Write(buf[:chunk])
			if werr != nil {
				return
			}
			remaining -= nw
		}
	}))
	defer server.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(server.Client(), req, testMaxResponseBodySize)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	n, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	assert.Equal(t, testMaxResponseBodySize, n, "wrapper must cap the body when limit is set")
}

// TestHTTPRequestWrapper_UnlimitedByDefault verifies that a zero limit leaves
// the body readable beyond any artificial small cap.
func TestHTTPRequestWrapper_UnlimitedByDefault(t *testing.T) {
	const bodySize = 8 * 1024
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, bodySize))
	}))
	defer server.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(server.Client(), req, 0)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	n, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	assert.Equal(t, int64(bodySize), n, "wrapper must not cap the body when limit is 0")
}

// TestHTTPRequestWrapper_PreservesBodyOnErrorStatus verifies that non-200
// response bodies remain intact for callers regardless of the active log level
// (including debug and verbose modes where httpRequestWrapper logs the body).
func TestHTTPRequestWrapper_PreservesBodyOnErrorStatus(t *testing.T) {
	const errorPayload = `{"detail":"Please authenticate."}`
	statuses := []int{
		http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
	}
	logLevels := []struct {
		name      string
		level     levels.Level
		expectLog bool
	}{
		{name: "info", level: levels.LevelInfo, expectLog: false},
		{name: "debug", level: levels.LevelDebug, expectLog: true},
		{name: "verbose", level: levels.LevelVerbose, expectLog: true},
	}

	for _, ll := range logLevels {
		t.Run(ll.name, func(t *testing.T) {
			for _, status := range statuses {
				t.Run(http.StatusText(status), func(t *testing.T) {
					logs := setTestLogLevel(t, ll.level)
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						_, _ = io.WriteString(w, errorPayload)
					}))
					defer server.Close()

					session, ctx := newConnectionTestSession(t)

					for _, method := range []string{http.MethodGet, http.MethodPost} {
						var (
							resp *http.Response
							err  error
						)
						if method == http.MethodGet {
							resp, err = session.SimpleGet(ctx, server.URL)
						} else {
							resp, err = session.Post(ctx, server.URL, "", nil, strings.NewReader(`{"q":"example.com"}`))
						}

						var statusErr *StatusCodeError
						require.ErrorAs(t, err, &statusErr)
						assert.Equal(t, status, statusErr.StatusCode)
						require.NotNil(t, resp)

						var parsed struct {
							Detail string `json:"detail"`
						}
						decodeErr := json.NewDecoder(resp.Body).Decode(&parsed)
						session.DiscardHTTPResponse(resp)

						require.NoError(t, decodeErr, "%s %d body must remain readable", method, status)
						assert.Equal(t, "Please authenticate.", parsed.Detail)
					}

					if ll.expectLog {
						assert.Contains(t, logs.combined(), errorPayload)
					} else {
						assert.NotContains(t, logs.combined(), errorPayload)
					}
				})
			}
		})
	}
}

func TestHTTPRequestWrapper_OKResponseWithDebugLogging(t *testing.T) {
	const payload = "sub1.example.com\nsub2.example.com\n"
	logs := setTestLogLevel(t, levels.LevelVerbose)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	}))
	defer server.Close()

	session, ctx := newConnectionTestSession(t)
	resp, err := session.SimpleGet(ctx, server.URL)
	require.NoError(t, err)

	body, readErr := io.ReadAll(resp.Body)
	session.DiscardHTTPResponse(resp)

	require.NoError(t, readErr)
	assert.Equal(t, payload, string(body))
	assert.NotContains(t, logs.combined(), "Response for failed request")
}

func TestHTTPRequestWrapper_PreservesCloseBehaviorOnDebug(t *testing.T) {
	const payload = `{"detail":"rate limited"}`
	logs := setTestLogLevel(t, levels.LevelVerbose)

	orig := &trackedBody{Reader: newStringReader(payload)}
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body:       orig,
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid/api", nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	require.NotNil(t, resp)
	assert.False(t, orig.closed, "debug logging must not close the underlying body before the caller does")

	body, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	assert.Equal(t, payload, string(body))
	assert.Contains(t, logs.combined(), payload)

	session := &Session{}
	session.DiscardHTTPResponse(resp)
	assert.True(t, orig.closed, "DiscardHTTPResponse must close the underlying body")
}

func TestHTTPRequestWrapper_ErrorStatusRespectsBodyLimitOnDebug(t *testing.T) {
	logs := setTestLogLevel(t, levels.LevelVerbose)

	orig := &trackedBody{Reader: newInfiniteReader()}
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       orig,
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid/api", nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(client, req, testMaxResponseBodySize)
	require.Error(t, err)
	require.NotNil(t, resp)

	n, copyErr := io.Copy(io.Discard, resp.Body)
	require.NoError(t, copyErr)
	assert.Equal(t, testMaxResponseBodySize, n)
	assert.NotEmpty(t, logs.combined())

	require.NoError(t, resp.Body.Close())
	assert.True(t, orig.closed)
}

func TestHTTPRequestWrapper_PreservesReadErrorOnDebug(t *testing.T) {
	_ = setTestLogLevel(t, levels.LevelVerbose)

	orig := &failingBody{}
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       orig,
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid/api", nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(client, req, 0)
	require.Error(t, err)
	require.NotNil(t, resp)

	data, readErr := io.ReadAll(resp.Body)
	assert.Equal(t, "partial", string(data))
	require.Error(t, readErr)
	assert.EqualError(t, readErr, "mock read failure")

	session := &Session{}
	session.DiscardHTTPResponse(resp)
	assert.True(t, orig.closed)
}

func TestHTTPRequestWrapper_NilBodyOnDebug(t *testing.T) {
	logs := setTestLogLevel(t, levels.LevelVerbose)

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       nil,
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid/api", nil)
	require.NoError(t, err)

	var (
		resp   *http.Response
		reqErr error
	)
	require.NotPanics(t, func() {
		resp, reqErr = httpRequestWrapper(client, req, 0)
	})
	var statusErr *StatusCodeError
	require.ErrorAs(t, reqErr, &statusErr)
	assert.Equal(t, http.StatusBadGateway, statusErr.StatusCode)
	require.NotNil(t, resp)
	require.NotNil(t, resp.Body)
	data, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	assert.Empty(t, data)
	require.NoError(t, resp.Body.Close())
	assert.Contains(t, logs.combined(), "Response for failed request against http://example.invalid/api:")
}

func TestSessionConnectionReuse_ErrorStatusWithDebug(t *testing.T) {
	_ = setTestLogLevel(t, levels.LevelVerbose)

	var connections atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"detail":"slow down"}`)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)

	session, ctx := newConnectionTestSession(t)
	for i := range 6 {
		resp, err := session.SimpleGet(ctx, server.URL)
		require.Error(t, err)
		require.NotNil(t, resp)
		if i < 3 {
			body, readErr := io.ReadAll(resp.Body)
			require.NoError(t, readErr)
			assert.Equal(t, `{"detail":"slow down"}`, string(body))
		}
		session.DiscardHTTPResponse(resp)
	}
	require.Equal(t, int64(1), connections.Load(), "keep-alive connection must be reused across error responses with debug logging")
}

// --- small helpers (avoid pulling in strings/bytes just for the readers) ---

type infiniteReader struct{}

func (infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func newInfiniteReader() io.Reader { return infiniteReader{} }

func newStringReader(s string) io.Reader { return &stringReader{data: s} }

type stringReader struct {
	data string
	pos  int
}

func (s *stringReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := copy(p, s.data[s.pos:])
	s.pos += n
	return n, nil
}

func TestHTTPRequestWrapper_DebugLogKeepsFailedBody(t *testing.T) {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	t.Cleanup(func() { gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"detail":"Please authenticate."}`)
	}))
	defer server.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := httpRequestWrapper(server.Client(), req, 0)
	require.Error(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, `{"detail":"Please authenticate."}`, string(body))
}
