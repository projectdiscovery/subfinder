package resolve

import (
	"context"
	"sync"

	"github.com/miekg/dns"

	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// DefaultResolvers contains the default list of resolvers known to be good
var DefaultResolvers = []string{
	"1.1.1.1:53",        // Cloudflare primary
	"1.0.0.1:53",        // Cloudflare secondary
	"8.8.8.8:53",        // Google primary
	"8.8.4.4:53",        // Google secondary
	"9.9.9.9:53",        // Quad9 Primary
	"9.9.9.10:53",       // Quad9 Secondary
	"77.88.8.8:53",      // Yandex Primary
	"77.88.8.1:53",      // Yandex Secondary
	"208.67.222.222:53", // OpenDNS Primary
	"208.67.220.220:53", // OpenDNS Secondary
}

// Resolver is a struct for resolving DNS names
type Resolver struct {
	DNSClient   *dnsx.DNSX
	Resolvers   []string
	lookupSlots chan struct{}
}

// WithConcurrencyLimit returns a copy whose pools share a worker and lookup limit.
// The DNS client is shared; the original resolver is unchanged. Nonpositive limits use one slot.
func (r *Resolver) WithConcurrencyLimit(limit int) *Resolver {
	if limit < 1 {
		limit = 1
	}

	bounded := *r
	bounded.lookupSlots = make(chan struct{}, limit)

	return &bounded
}

func (r *Resolver) lookup(ctx context.Context, host string) ([]string, error) {
	if err := r.acquire(ctx); err != nil {
		return nil, err
	}

	if r.lookupSlots != nil {
		defer func() { <-r.lookupSlots }()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// DNSX does not accept a context: an active lookup completes within its own timeout.
	return lookupAddrs(r.DNSClient, host)
}

// aaaaClients caches, per client, a copy of it that asks AAAA questions.
var aaaaClients sync.Map

// lookupAddrs returns the A records of host, or its AAAA records when it has
// no A record, so a host reachable only over IPv6 is not reported as unresolved.
func lookupAddrs(client *dnsx.DNSX, host string) ([]string, error) {
	hosts, err := client.Lookup(host)
	if len(hosts) > 0 {
		return hosts, nil
	}

	v6, v6Err := lookupAAAA(client, host)
	if len(v6) > 0 {
		return v6, nil
	}
	if err == nil {
		err = v6Err
	}

	return hosts, err
}

func lookupAAAA(client *dnsx.DNSX, host string) ([]string, error) {
	cached, ok := aaaaClients.Load(client)
	if !ok {
		options := *client.Options
		options.QuestionTypes = []uint16{dns.TypeAAAA}
		v6, err := dnsx.New(options)
		if err != nil {
			return nil, err
		}
		cached, _ = aaaaClients.LoadOrStore(client, v6)
	}

	data, err := cached.(*dnsx.DNSX).QueryOne(host)
	if err != nil || data == nil {
		return nil, err
	}

	return data.AAAA, nil
}

func (r *Resolver) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if r.lookupSlots == nil {
		return nil
	}

	select {
	case r.lookupSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// New creates a new resolver struct with the default resolvers
func New() *Resolver {
	return &Resolver{
		Resolvers: []string{},
	}
}
