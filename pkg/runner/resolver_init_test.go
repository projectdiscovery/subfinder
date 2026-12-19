package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/stretchr/testify/require"
)

func TestInitializeResolverHonorsResolverList(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	resolverFile := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolverFile, []byte("192.0.2.53\n192.0.2.54:5353\n"), 0600))

	opts := &Options{
		ProviderConfig: providerFile,
		ResolverList:   resolverFile,
	}
	r, err := NewRunner(opts)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.53:53", "192.0.2.54:5353"}, r.resolverClient.DNSClient.Options.BaseResolvers)
	require.Empty(t, opts.Resolvers)
}

func TestInitializeResolverCombinesListAndFlagsWithoutDefaults(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	resolverFile := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolverFile, []byte("192.0.2.53\n"), 0600))

	r, err := NewRunner(&Options{
		ProviderConfig: providerFile,
		ResolverList:   resolverFile,
		Resolvers:      []string{"198.51.100.10"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.53:53", "198.51.100.10:53"}, r.resolverClient.DNSClient.Options.BaseResolvers)
}

func TestInitializeResolverFallsBackToDefaultsWhenEmpty(t *testing.T) {
	dir := t.TempDir()
	providerFile := filepath.Join(dir, "providers.yaml")
	require.NoError(t, os.WriteFile(providerFile, []byte("{}\n"), 0600))

	r, err := NewRunner(&Options{
		ProviderConfig: providerFile,
	})
	require.NoError(t, err)
	require.Equal(t, resolve.DefaultResolvers, r.resolverClient.DNSClient.Options.BaseResolvers)
}
