package subscraping

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCreateMultiPartKey(t *testing.T) {
	tests := []struct {
		key   string
		partA string
		partB string
		ok    bool
	}{
		{"user:password", "user", "password", true},
		// a password may hold colons of its own
		{"user:pa:ss:word", "user", "pa:ss:word", true},
		{"user:", "user", "", true},
		{"nocolon", "", "", false},
		{"", "", "", false},
	}
	for _, test := range tests {
		partA, partB, ok := createMultiPartKey(test.key)
		require.Equal(t, test.ok, ok, test.key)
		require.Equal(t, test.partA, partA, test.key)
		require.Equal(t, test.partB, partB, test.key)
	}
}

func TestCreateApiKeysKeepsColonsInTheSecret(t *testing.T) {
	type cred struct{ user, pass string }
	keys := CreateApiKeys([]string{"alice:s3:cr:et", "bob:plain", "broken"}, func(k, v string) cred {
		return cred{k, v}
	})
	require.Equal(t, []cred{{"alice", "s3:cr:et"}, {"bob", "plain"}}, keys)
}
