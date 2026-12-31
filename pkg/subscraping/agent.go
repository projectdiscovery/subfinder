package subscraping

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/corpix/uarand"
	"github.com/projectdiscovery/ratelimit"

	"github.com/projectdiscovery/gologger"
	"golang.org/x/net/idna"
)

// limitedResponseBody wraps a response body so that at most maxSize bytes can
// be read from it, while still closing the underlying body (so no
// connection/body leak). It is applied centrally so every source inherits the
// cap regardless of how it consumes the body (io.ReadAll, json.Decoder,
// bufio.Scanner, etc.).
type limitedResponseBody struct {
	io.Reader // io.LimitReader over the original body
	io.Closer // the original body's Close
}

// LimitResponseBody caps response.Body at maxSize bytes in place when maxSize
// is greater than zero. A maxSize of 0 or less leaves the body unchanged
// (unlimited; the default). It preserves the original body's Close.
// Exported so sources that (rarely) issue a raw client.Do — bypassing the
// session's httpRequestWrapper — can opt into the same protection.
func LimitResponseBody(response *http.Response, maxSize int64) {
	if response == nil || response.Body == nil || maxSize <= 0 {
		return
	}
	response.Body = &limitedResponseBody{
		Reader: io.LimitReader(response.Body, maxSize),
		Closer: response.Body,
	}
}

// ParseProxy parses a proxy URL and rejects one without a host. The error does
// not repeat the value, because it may hold a password.
func ParseProxy(proxy string) (*url.URL, error) {
	proxyURL, err := url.Parse(proxy)
	if err != nil || proxyURL.Host == "" {
		return nil, errors.New("invalid proxy: expected a URL such as http://127.0.0.1:8080")
	}
	return proxyURL, nil
}

// NewSession creates a new session object for a domain
func NewSession(domain string, proxy string, multiRateLimiter *ratelimit.MultiLimiter, timeout int) (*Session, error) {
	Transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		// Sources send API keys, so the server certificate must be verified.
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: (&net.Dialer{
			Timeout: time.Duration(timeout) * time.Second,
		}).DialContext,
	}

	// Add proxy
	if proxy != "" {
		proxyURL, err := ParseProxy(proxy)
		if err != nil {
			return nil, err
		}
		Transport.Proxy = http.ProxyURL(proxyURL)
	}

	client := &http.Client{
		Transport:     Transport,
		Timeout:       time.Duration(timeout) * time.Second,
		CheckRedirect: checkSourceRedirect,
	}

	session := &Session{Client: client, Timeout: timeout}

	// Initiate rate limit instance
	session.MultiRateLimiter = multiRateLimiter

	// Create a new extractor object for the current domain
	extractor, err := NewSubdomainExtractor(domain)
	session.Extractor = extractor

	return session, err
}

// sourceHeadersKey marks, on a request's context, the names of the headers that
// a source set, such as X-API-Key.
type sourceHeadersKey struct{}

// checkSourceRedirect keeps the headers that a source set on the host the
// request was sent to. net/http copies every header to a redirect target and
// drops only Authorization, Cookie and the like when the host changes, so an
// API key sent as X-API-Key followed any redirect to another host. A redirect
// to the same host, or to one of its subdomains, keeps them, as net/http does
// for its own sensitive headers.
func checkSourceRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 || req.URL == nil || via[0].URL == nil {
		return nil
	}
	if !isDowngraded(req, via) && isDomainOrSubdomain(req.URL.Hostname(), via[0].URL.Hostname()) {
		return nil
	}
	if carriesSourceKey(via[0]) {
		// Stop here and hand back the redirect response: the key must not
		// reach another host or downgrade off HTTPS, and Referer would give
		// away a query key.
		return http.ErrUseLastResponse
	}
	return nil
}

// carriesSourceKey reports whether the request holds a source key, in a header
// the source set or in a credential query parameter of its URL.
func isDowngraded(req *http.Request, via []*http.Request) bool {
	if strings.EqualFold(req.URL.Scheme, "https") {
		return false
	}
	for _, hop := range via {
		if hop.URL != nil && strings.EqualFold(hop.URL.Scheme, "https") {
			return true
		}
	}
	return false
}

func carriesSourceKey(req *http.Request) bool {
	names, _ := req.Context().Value(sourceHeadersKey{}).([]string)
	for _, name := range names {
		if _, ok := redirectSafeHeaders[http.CanonicalHeaderKey(name)]; !ok {
			return true
		}
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Cookie2"} {
		if req.Header.Get(h) != "" {
			return true
		}
	}
	rawURL := req.URL.String()
	if redactQueryCredentials(rawURL) != rawURL {
		return true
	}
	if redact, ok := req.Context().Value(CtxRedactURLArg).(func(string) string); ok && redact(rawURL) != rawURL {
		return true
	}
	return false
}

// redirectSafeHeaders describe the request or its body and carry no
// credential, so they stay on a redirect to another host. Content-Type has to
// stay for a 307 or 308 that resends the body.
var redirectSafeHeaders = map[string]struct{}{
	"Accept":          {},
	"Accept-Encoding": {},
	"Accept-Language": {},
	"Content-Type":    {},
	"User-Agent":      {},
}

// isDomainOrSubdomain reports whether sub is parent or a subdomain of it. An
// IP address has no subdomains.
func isDomainOrSubdomain(sub, parent string) bool {
	sub, parent = normalizeHost(sub), normalizeHost(parent)
	if sub == parent {
		return true
	}
	// net.ParseIP rejects an IPv6 address with a zone, and a zone such as
	// "::1%.api.example.com" would otherwise match by suffix, so a host with
	// ":" or "%" is never a subdomain, as in net/http
	if strings.ContainsAny(sub, ":%") || net.ParseIP(parent) != nil || net.ParseIP(sub) != nil {
		return false
	}
	return strings.HasSuffix(sub, "."+parent)
}

// normalizeHost lowercases host, drops one trailing root dot and converts an
// internationalized name to its ASCII form, so that equal names compare equal.
func normalizeHost(host string) string {
	// convert first, as net/http does before it dials: lowercasing first
	// turns U+0130 into "i", so a name net/http dials as xn--... would
	// compare equal to the request host
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// Get makes a GET request to a URL with extended parameters
func (s *Session) Get(ctx context.Context, getURL, cookies string, headers map[string]string) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodGet, getURL, cookies, headers, nil, BasicAuth{})
}

// SimpleGet makes a simple GET request to a URL
func (s *Session) SimpleGet(ctx context.Context, getURL string) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodGet, getURL, "", map[string]string{}, nil, BasicAuth{})
}

// Post makes a POST request to a URL with extended parameters
func (s *Session) Post(ctx context.Context, postURL, cookies string, headers map[string]string, body io.Reader) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodPost, postURL, cookies, headers, body, BasicAuth{})
}

// SimplePost makes a simple POST request to a URL
func (s *Session) SimplePost(ctx context.Context, postURL, contentType string, body io.Reader) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodPost, postURL, "", map[string]string{"Content-Type": contentType}, body, BasicAuth{})
}

// HTTPRequest makes any HTTP request to a URL with extended parameters
func (s *Session) HTTPRequest(ctx context.Context, method, requestURL, cookies string, headers map[string]string, body io.Reader, basicAuth BasicAuth) (*http.Response, error) {
	var redactURL func(string) string
	if redact, ok := ctx.Value(CtxRedactURLArg).(func(string) string); ok {
		redactURL = redact
	}

	if len(headers) > 0 {
		names := make([]string, 0, len(headers))
		for key := range headers {
			names = append(names, key)
		}
		ctx = context.WithValue(ctx, sourceHeadersKey{}, names)
	}

	req, err := http.NewRequestWithContext(ctx, method, requestURL, body)
	if err != nil {
		return nil, redactHTTPError(err, []func(string) string{redactURL}, nil)
	}

	req.Header.Set("User-Agent", uarand.GetRandom())
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en")

	if basicAuth.Username != "" || basicAuth.Password != "" {
		req.SetBasicAuth(basicAuth.Username, basicAuth.Password)
	}

	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}

	for key, value := range headers {
		req.Header.Set(key, value)
	}

	sourceName := ctx.Value(CtxSourceArg).(string)

	var mrlErr error
	if s.RequestLimiter != nil {
		mrlErr = s.RequestLimiter.Wait(ctx, sourceName)
	} else {
		mrlErr = s.MultiRateLimiter.Take(sourceName)
	}

	if mrlErr != nil {
		return nil, mrlErr
	}

	return httpRequestWrapper(s.Client, req, s.MaxResponseBodySize, redactURL)
}

// DiscardHTTPResponse discards the response content by demand
func (s *Session) DiscardHTTPResponse(response *http.Response) {
	if response == nil {
		return
	}
	// Close regardless of how draining went. Returning early on a drain error
	// used to leak the connection in exactly the case this helper exists to
	// handle, and every source now reaches it through a defer.
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			gologger.Warning().Msgf("Could not close response body: %s\n", closeErr)
		}
	}()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		gologger.Warning().Msgf("Could not discard response body: %s\n", err)
	}
}

// Close the session
func (s *Session) Close() {
	if s.MultiRateLimiter != nil {
		s.MultiRateLimiter.Stop()
	}

	s.Client.CloseIdleConnections()
}

func httpRequestWrapper(client *http.Client, request *http.Request, maxResponseBodySize int64, redactURL ...func(string) string) (*http.Response, error) {
	response, err := client.Do(request)
	if err != nil {
		return nil, redactHTTPError(err, redactURL, request.Header)
	}

	// Optionally cap the untrusted response body centrally so every source
	// (and the debug-logging path below) inherits the same bound when enabled.
	LimitResponseBody(response, maxResponseBodySize)

	if response.StatusCode != http.StatusOK {
		rawRequestURL := request.URL.String()
		redactedRequestURL := redactURLString(rawRequestURL, redactURL)
		requestURL, _ := url.QueryUnescape(redactedRequestURL)

		gologger.Debug().MsgFunc(func() string {
			if response.Body == nil {
				return fmt.Sprintf("Response for failed request against %s:\n", requestURL)
			}
			body, readErr := io.ReadAll(response.Body)
			var restored io.Reader = bytes.NewReader(body)
			if readErr != nil {
				restored = io.MultiReader(restored, errReader{err: readErr})
			}
			// Sources read the failure reason from this body, so hand it back
			// while keeping the original Close, which releases the connection.
			response.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: restored,
				Closer: response.Body,
			}
			bodyText := redactSecretsIn(string(body), mergeSecrets(secretHeaderValues(request.Header), secretQueryValues(rawRequestURL, redactedRequestURL)))
			return fmt.Sprintf("Response for failed request against %s:\n%s", requestURL, bodyText)
		})
		return response, &StatusCodeError{StatusCode: response.StatusCode, URL: requestURL}
	}
	return response, nil
}

func redactURLString(rawURL string, redactURL []func(string) string) string {
	rawURL = redactQueryCredentials(rawURL)
	for _, redact := range redactURL {
		if redact != nil {
			rawURL = redact(rawURL)
		}
	}
	return rawURL
}

func redactHTTPError(err error, redactURL []func(string) string, headers http.Header) error {
	if err == nil {
		return err
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		redacted := *urlErr
		redacted.URL = redactURLString(urlErr.URL, redactURL)
		secrets := mergeSecrets(secretHeaderValues(headers), secretQueryValues(urlErr.URL, redacted.URL))
		redacted.URL = redactSecretsIn(redacted.URL, secrets)
		redacted.Err = redactErrorText(urlErr.Err, secrets, redactURL)
		return &redacted
	}
	return err
}

// secretQueryValues returns the original values of the query parameters that
// redaction masked, so the same values can be masked wherever else they show
// up, such as in the text of a wrapped error. Only a parameter that the
// redacted URL shows as name=redacted counts. A pair that a source redactor
// merely dropped while re-encoding the query is not a secret, and treating it
// as one would mask unrelated text. The query is split the same way
// redactQueryCredentials splits it, so values that url.ParseQuery rejects are
// still found. Each value appears once, longest first, up to a fixed bound.
func secretQueryValues(original, redacted string) []string {
	masked := make(map[string]struct{})
	for _, param := range rawQueryParams(redacted) {
		name, value, _ := strings.Cut(param, "=")
		if value == "redacted" {
			masked[queryParamName(name)] = struct{}{}
		}
	}
	if len(masked) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	var secrets []string
	add := func(secret string) {
		if len(secrets) >= maxSecretReplacements {
			return
		}
		if secret == "" || secret == "redacted" {
			return
		}
		if _, dup := seen[secret]; dup {
			return
		}
		seen[secret] = struct{}{}
		secrets = append(secrets, secret)
	}
	for _, param := range rawQueryParams(original) {
		name, value, _ := strings.Cut(param, "=")
		if _, isMasked := masked[queryParamName(name)]; !isMasked {
			continue
		}
		add(value)
		if decoded, err := url.QueryUnescape(value); err == nil {
			add(decoded)
			add(url.QueryEscape(decoded))
		}
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

// credentialHeaderNames lists request headers used to carry API keys, tokens,
// or session credentials. Names are compared in lowercase.
var credentialHeaderNames = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"apikey":              {},
	"api-key":             {},
	"x-api-key":           {},
	"x-apikey":            {},
	"x-api-access":        {},
	"x-access-token":      {},
	"x-auth-token":        {},
	"x-api-token":         {},
	"private-token":       {},
	"x-quaketoken":        {},
	"x-blobr-key":         {},
}

// secretHeaderValues returns credential values carried in sensitive request
// headers so echoed secrets in failed response bodies or transport errors are
// masked alongside query-string credentials. Each value appears once, longest
// first, up to maxSecretReplacements.
func secretHeaderValues(headers http.Header) []string {
	if len(headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		if _, sensitive := credentialHeaderNames[strings.ToLower(name)]; sensitive {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)

	seen := make(map[string]struct{})
	var secrets []string
	add := func(secret string) {
		if len(secrets) >= maxSecretReplacements || secret == "" || secret == "redacted" {
			return
		}
		if _, dup := seen[secret]; dup {
			return
		}
		seen[secret] = struct{}{}
		secrets = append(secrets, secret)
	}
	addJSONEscaped := func(secret string) {
		if escaped := jsonEscapedSecret(secret); escaped != "" {
			add(escaped)
		}
		if escaped := jsonEscapedNoHTMLSecret(secret); escaped != "" {
			add(escaped)
		}
	}

	for _, name := range names {
		lower := strings.ToLower(name)
		for _, raw := range headers[name] {
			val := strings.TrimSpace(raw)
			if val == "" {
				continue
			}
			if lower == "cookie" {
				for _, part := range strings.Split(val, ";") {
					_, cval, hasEq := strings.Cut(part, "=")
					if !hasEq {
						continue
					}
					cval = strings.TrimSpace(cval)
					if len(cval) >= 4 {
						add(cval)
						add(url.QueryEscape(cval))
						addJSONEscaped(cval)
					}
					if len(cval) >= 2 && cval[0] == '"' && cval[len(cval)-1] == '"' {
						unquoted := cval[1 : len(cval)-1]
						if len(unquoted) >= 4 {
							add(unquoted)
							add(url.QueryEscape(unquoted))
							addJSONEscaped(unquoted)
						}
					}
				}
				continue
			}
			add(val)
			add(url.QueryEscape(val))
			addJSONEscaped(val)
			if lower == "authorization" || lower == "proxy-authorization" {
				if idx := strings.IndexAny(val, " \t"); idx > 0 {
					scheme := val[:idx]
					rest := strings.TrimSpace(val[idx+1:])
					if rest != "" {
						if strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "token") {
							add(rest)
							add(url.QueryEscape(rest))
							addJSONEscaped(rest)
						} else if strings.EqualFold(scheme, "basic") {
							add(rest)
							add(url.QueryEscape(rest))
							if decoded, err := base64.StdEncoding.DecodeString(rest); err == nil {
								decStr := string(decoded)
								if _, pass, hasColon := strings.Cut(decStr, ":"); hasColon {
									add(decStr)
									addJSONEscaped(decStr)
									if pass != "" {
										add(pass)
										add(url.QueryEscape(pass))
										addJSONEscaped(pass)
									}
								}
							}
						}
					}
				}
				continue
			}
			add(url.QueryEscape(val))
			addJSONEscaped(val)
		}
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

// jsonEscapedSecret returns s encoded as a JSON string body (without outer
// quotes) so passwords containing quotes, backslashes, or control characters
// are masked when echoed inside JSON error bodies.
func jsonEscapedSecret(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return ""
	}
	return string(b[1 : len(b)-1])
}

// jsonEscapedNoHTMLSecret returns s encoded as a JSON string body with HTML
// escaping disabled, matching servers that echo &, <, or > literally inside JSON.
func jsonEscapedNoHTMLSecret(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b) < 2 {
		return ""
	}
	return string(b[1 : len(b)-1])
}

// mergeSecrets combines two secret lists while preserving first before second
// when capping at maxSecretReplacements, so header secrets are not evicted by
// many query parameters.
func mergeSecrets(first, second []string) []string {
	if len(first) == 0 {
		return second
	}
	if len(second) == 0 {
		return first
	}
	// Keep both bounded sets (headers and query secrets) so many encoded cookie
	// variants cannot evict query credentials. redactSecretsIn still enforces
	// maxSecretReplacements on values that actually appear in the text.
	maxMerged := 2 * maxSecretReplacements
	firstCap := min(len(first), maxSecretReplacements)
	secondCap := min(len(second), maxSecretReplacements)
	capHint := firstCap + secondCap
	seen := make(map[string]struct{}, capHint)
	merged := make([]string, 0, capHint)
	for _, list := range [][]string{first, second} {
		for _, secret := range list {
			if len(merged) >= maxMerged {
				break
			}
			if _, dup := seen[secret]; dup {
				continue
			}
			seen[secret] = struct{}{}
			merged = append(merged, secret)
		}
	}
	sort.SliceStable(merged, func(i, j int) bool { return len(merged[i]) > len(merged[j]) })
	return merged
}

// maxSecretReplacements bounds how many distinct secret values are expanded
// into a replacer, so a huge query cannot amplify memory.
const maxSecretReplacements = 64

// redactSecretsIn masks in text only the secrets that occur in it, up to a
// fixed bound, so a large query cannot amplify memory through a replacer.
func redactSecretsIn(text string, secrets []string) string {
	if len(secrets) == 0 {
		return text
	}
	// Match the 2*maxSecretReplacements bound used by mergeSecrets so both
	// bounded header and query sets can be masked together.
	maxPairs := 4 * maxSecretReplacements
	pairs := make([]string, 0, maxPairs)
	for _, secret := range secrets {
		if len(pairs) >= maxPairs {
			break
		}
		if strings.Contains(text, secret) {
			pairs = append(pairs, secret, "redacted")
		}
	}
	if len(pairs) == 0 {
		return text
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// queryParamName returns the decoded, lowercased name of a raw query
// parameter, so the same parameter matches however it was spelled.
func queryParamName(name string) string {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	return strings.ToLower(name)
}

// rawQueryParams returns the name=value pairs of the query in rawURL as they
// are written, without decoding them.
func rawQueryParams(rawURL string) []string {
	rawURL, _, _ = strings.Cut(rawURL, "#")
	_, query, ok := strings.Cut(rawURL, "?")
	if !ok || query == "" {
		return nil
	}
	return strings.Split(query, "&")
}

// embeddedURLPattern matches URL-like text with a query inside an error
// message, such as the Location header that a failed redirect quotes.
var embeddedURLPattern = regexp.MustCompile(`[^\s"'<>]*\?[^\s"'<>]*`)

// redactErrorText masks every secret in the message of err. The original error
// stays reachable through Unwrap, so checks such as errors.Is and timeouts
// keep working.
func redactErrorText(err error, secrets []string, redactURL []func(string) string) error {
	if err == nil {
		return err
	}
	msg := err.Error()
	redactedMsg := msg
	// A wrapped error can repeat the query in another spelling, for example
	// with its own percent escapes, so also redact any URL quoted in the text.
	redactedMsg = embeddedURLPattern.ReplaceAllStringFunc(redactedMsg, func(embedded string) string {
		return redactURLString(embedded, redactURL)
	})
	if len(secrets) > 0 {
		// One pass over the message: text that a replacement inserts is never
		// scanned again, so the message cannot grow by feeding on itself.
		redactedMsg = redactSecretsIn(redactedMsg, secrets)
	}
	if redactedMsg == msg {
		return err
	}
	return &redactedError{msg: redactedMsg, err: err}
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }

func (e *redactedError) Unwrap() error { return e.err }

// Temporary lets url.Error.Temporary see through the redaction.
func (e *redactedError) Temporary() bool {
	var temporary interface{ Temporary() bool }
	return errors.As(e.err, &temporary) && temporary.Temporary()
}

// Timeout lets url.Error.Timeout see through the redaction.
func (e *redactedError) Timeout() bool {
	var timeout interface{ Timeout() bool }
	return errors.As(e.err, &timeout) && timeout.Timeout()
}

// credentialQueryParams are the query parameters that sources use to send an
// API key or token. Names are compared without regard to case.
var credentialQueryParams = map[string]struct{}{
	"key":          {},
	"apikey":       {},
	"api_key":      {},
	"api-key":      {},
	"token":        {},
	"access_token": {},
	"secret":       {},
	"password":     {},
}

// redactQueryCredentials masks the value of every credential query parameter,
// so the URL of a failed request can be logged and returned in an error
// without the key. The rest of the URL, including the order of the other
// parameters, is left as it is.
func redactQueryCredentials(rawURL string) string {
	return redactQueryParams(rawURL, func(name string) bool {
		_, sensitive := credentialQueryParams[name]
		return sensitive
	})
}

// RedactQueryParam masks the value of each named query parameter in rawURL.
// Names are compared without regard to case. It works on the raw text, so it
// still masks the value when the URL does not parse or the value holds
// characters that url.ParseQuery rejects. Sources that send their key under a
// name outside the shared list can register it through CtxRedactURLArg.
func RedactQueryParam(rawURL string, names ...string) string {
	return redactQueryParams(rawURL, func(name string) bool {
		for _, candidate := range names {
			if strings.EqualFold(name, candidate) {
				return true
			}
		}
		return false
	})
}

// redactQueryParams masks the value of every query parameter whose decoded,
// lowercased name sensitive reports as a credential.
func redactQueryParams(rawURL string, sensitive func(name string) bool) string {
	// The fragment comes last and may itself contain a "?", so split it off
	// before looking for the query.
	withoutFragment, fragment, hasFragment := strings.Cut(rawURL, "#")
	base, query, ok := strings.Cut(withoutFragment, "?")
	if !ok || query == "" {
		return rawURL
	}

	params := strings.Split(query, "&")
	changed := false
	for i, param := range params {
		name, _, hasValue := strings.Cut(param, "=")
		if !hasValue {
			continue
		}
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		if !sensitive(strings.ToLower(decoded)) {
			continue
		}
		params[i] = name + "=redacted"
		changed = true
	}
	if !changed {
		return rawURL
	}

	redacted := base + "?" + strings.Join(params, "&")
	if hasFragment {
		redacted += "#" + fragment
	}
	return redacted
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

// StatusCodeError is returned for a source response whose status is not 200 OK.
type StatusCodeError struct {
	StatusCode int
	URL        string
}

func (e *StatusCodeError) Error() string {
	return fmt.Sprintf("unexpected status code %d received from %s", e.StatusCode, e.URL)
}
