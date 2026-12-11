package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A provider config passed with -pc is the file the user expects to be read.
// Loading the default location instead drops every key in it without a word,
// and with -silent there is not even a line to notice: the run just reports
// fewer subdomains.
func TestNewRunnerRejectsMissingProviderConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "providers.yaml")
	_, err := NewRunner(&Options{ProviderConfig: missing, Resolvers: []string{"127.0.0.1"}, Threads: 1})
	require.ErrorContains(t, err, "does not exist")
}

// The default location is created when it is missing, so an absent default
// must not stop the run.
func TestNewRunnerAllowsAbsentDefaultProviderConfig(t *testing.T) {
	orig := defaultProviderConfigLocation
	defaultProviderConfigLocation = filepath.Join(t.TempDir(), "providers.yaml")
	t.Cleanup(func() {
		defaultProviderConfigLocation = orig
	})

	t.Run("default path", func(t *testing.T) {
		_, err := NewRunner(&Options{ProviderConfig: defaultProviderConfigLocation, Resolvers: []string{"127.0.0.1"}, Threads: 1})
		require.NoError(t, err)
	})

	t.Run("empty path", func(t *testing.T) {
		_, err := NewRunner(&Options{ProviderConfig: "", Resolvers: []string{"127.0.0.1"}, Threads: 1})
		require.NoError(t, err)
	})
}

// A config that exists is still read from the path the user gave.
func TestNewRunnerLoadsExplicitProviderConfig(t *testing.T) {
	t.Setenv("CHAOS_API_KEY", "")
	file := filepath.Join(t.TempDir(), "providers.yaml")
	require.NoError(t, os.WriteFile(file, []byte("chaos:\n  - key-from-file\n"), 0600))
	r, err := NewRunner(&Options{ProviderConfig: file, Resolvers: []string{"127.0.0.1"}, Threads: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"key-from-file"}, r.providerKeys["chaos"])
}
