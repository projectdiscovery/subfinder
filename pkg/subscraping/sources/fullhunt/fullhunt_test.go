package fullhunt

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBuildSubdomainsURLEscapesDomain(t *testing.T) {
	got := buildSubdomainsURL("example.com/../../admin?x=1#frag")
	assert.Equal(t, "https://fullhunt.io/api/v1/domain/example.com%2F..%2F..%2Fadmin%3Fx=1%23frag/subdomains", got)
}
