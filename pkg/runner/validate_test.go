package runner

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateOptionsTimeouts(t *testing.T) {
	tests := []struct {
		name    string
		timeout int
		maxTime int
		wantErr string
	}{
		{name: "positive durations", timeout: 1, maxTime: 1},
		{name: "zero timeout", timeout: 0, maxTime: 1, wantErr: "timeout must be positive"},
		{name: "negative timeout", timeout: -1, maxTime: 1, wantErr: "timeout must be positive"},
		{name: "zero max time", timeout: 1, maxTime: 0, wantErr: "max-time must be positive"},
		{name: "negative max time", timeout: 1, maxTime: -1, wantErr: "max-time must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := Options{
				Domain:             []string{"example.com"},
				Threads:            1,
				Timeout:            tt.timeout,
				MaxEnumerationTime: tt.maxTime,
			}
			err := options.validateOptions()
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestNewRunnerProxy(t *testing.T) {
	orig := defaultProviderConfigLocation
	defaultProviderConfigLocation = filepath.Join(t.TempDir(), "providers.yaml")
	t.Cleanup(func() { defaultProviderConfigLocation = orig })

	const wantErr = "invalid proxy: expected a URL such as http://127.0.0.1:8080"
	tests := []struct {
		name    string
		proxy   string
		wantErr string
	}{
		{name: "no proxy"},
		{name: "http", proxy: "http://127.0.0.1:8080"},
		{name: "socks5 with password", proxy: "socks5://user:pass@127.0.0.1:1080"},
		{name: "unknown scheme", proxy: "htp://127.0.0.1:8080"},
		{name: "address without scheme", proxy: "127.0.0.1:8080", wantErr: wantErr},
		{name: "name without scheme", proxy: "localhost:8080", wantErr: wantErr},
		{name: "trailing space", proxy: "http://127.0.0.1:8080 ", wantErr: wantErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewRunner(&Options{Proxy: tt.proxy, Resolvers: []string{"127.0.0.1"}, Threads: 1})
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}
