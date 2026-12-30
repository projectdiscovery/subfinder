package intelx

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

func TestIntelXEscapesKeyAndSearchID(t *testing.T) {
	const rawKey = "ab+cd/ef=1&extra=2"
	const rawID = "id+1&limit=1"
	var postRawQuery, getRawQuery, getID, getLimit string
	transport := keyFilterTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			postRawQuery = req.URL.RawQuery
			return jsonResponse(req, http.StatusOK, `{"id":"`+rawID+`","status":0}`)
		}
		getRawQuery = req.URL.RawQuery
		getID = req.URL.Query().Get("id")
		getLimit = req.URL.Query().Get("limit")
		return jsonResponse(req, http.StatusOK, `{"records":[],"status":1}`)
	})

	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: keyFilterLimiter{}, Extractor: extractor}
	source := &Source{}
	source.AddApiKeys([]string{"2.intelx.io:" + rawKey})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
	for range source.Run(ctx, "example.com", session) {
	}

	require.NotContains(t, postRawQuery, "&extra=2")
	require.NotContains(t, getRawQuery, "&extra=2")
	require.Equal(t, rawID, getID)
	require.Equal(t, "10000", getLimit)
	require.True(t, strings.Contains(getRawQuery, "limit=10000"))
}
