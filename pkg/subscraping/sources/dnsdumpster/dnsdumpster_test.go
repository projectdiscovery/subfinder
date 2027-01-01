package dnsdumpster

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBuildDomainURLEscapesDomain(t *testing.T) {
	got := buildDomainURL("example.com/../../admin?x=1#frag")
	assert.Equal(t, "https://api.dnsdumpster.com/domain/example.com%2F..%2F..%2Fadmin%3Fx=1%23frag", got)
}
