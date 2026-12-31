package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	contextutil "github.com/projectdiscovery/utils/context"
	fileutil "github.com/projectdiscovery/utils/file"
	mapsutil "github.com/projectdiscovery/utils/maps"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// Runner is an instance of the subdomain enumeration
// client used to orchestrate the whole process.
type Runner struct {
	options           *Options
	passiveAgent      *passive.Agent
	providerKeys      map[string][]string
	resolverClient    *resolve.Resolver
	rateLimit         *subscraping.CustomRateLimit
	newPassiveAgent   func() *passive.Agent
	sharedRateLimiter subscraping.RequestLimiter
	outputMu          *sync.Mutex
	domainOutput      bool
	matchRegexes      []*regexp.Regexp
	filterRegexes     []*regexp.Regexp
}

// NewRunner creates a new runner struct instance by parsing
// the configuration options, configuring sources, reading lists
// and setting up loggers, etc.
func NewRunner(options *Options) (*Runner, error) {
	options.ConfigureOutput()
	runner := &Runner{options: options}
	if err := options.validateProxy(); err != nil {
		return nil, err
	}
	if err := runner.compileFilters(); err != nil {
		return nil, err
	}

	var providerKeys map[string][]string

	// A provider config named on the command line is the file the keys are
	// expected to come from: falling back to the default location would drop
	// them without a word. Only an empty or default location may be absent,
	// because the default one is created at the end of options parsing.
	if options.ProviderConfig != "" && options.ProviderConfig != defaultProviderConfigLocation && !fileutil.FileExists(options.ProviderConfig) {
		return nil, fmt.Errorf("provider config %s does not exist", options.ProviderConfig)
	}

	// Check if the application loading with any provider configuration, then take it
	// Otherwise load the default provider config
	if fileutil.FileExists(options.ProviderConfig) {
		gologger.Info().Msgf("Loading provider config from %s", options.ProviderConfig)
		providerKeys = options.loadProvidersFrom(options.ProviderConfig)
	} else {
		gologger.Info().Msgf("Loading provider config from the default location: %s", defaultProviderConfigLocation)
		providerKeys = options.loadProvidersFrom(defaultProviderConfigLocation)
	}

	// Initialize the passive subdomain enumeration engine
	runner.initializePassiveEngine(providerKeys)

	// Initialize the subdomain resolver
	err := runner.initializeResolver()
	if err != nil {
		return nil, err
	}

	// Initialize the custom rate limit
	runner.rateLimit = &subscraping.CustomRateLimit{
		Custom: mapsutil.SyncLockMap[string, uint]{
			Map: make(map[string]uint),
		},
		CustomDuration: mapsutil.SyncLockMap[string, time.Duration]{
			Map: make(map[string]time.Duration),
		},
	}

	for source, sourceRateLimit := range options.RateLimits.AsMap() {
		if sourceRateLimit.MaxCount > 0 && sourceRateLimit.MaxCount <= math.MaxUint {
			_ = runner.rateLimit.Custom.Set(source, sourceRateLimit.MaxCount)
			if sourceRateLimit.Duration > 0 {
				_ = runner.rateLimit.CustomDuration.Set(source, sourceRateLimit.Duration)
			}
		}
	}

	return runner, nil
}

// RunEnumeration wraps RunEnumerationWithCtx with an empty context
func (r *Runner) RunEnumeration() error {
	ctx, _ := contextutil.WithValues(context.Background(), contextutil.ContextArg("All"), contextutil.ContextArg(strconv.FormatBool(r.options.All)))
	return r.RunEnumerationWithCtx(ctx)
}

// RunEnumerationWithCtx runs the subdomain enumeration flow on the targets specified
func (r *Runner) RunEnumerationWithCtx(ctx context.Context) error {
	var outputs []io.Writer
	if r.options.Output != nil {
		outputs = append(outputs, r.options.Output)
	}

	if r.options.CheckKeys {
		if r.options.OutputFile != "" {
			file, err := NewOutputWriter(r.options.JSON).createFile(r.options.OutputFile, false)
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			outputs = append(outputs, file)
		}
		return r.CheckKeys(ctx, io.MultiWriter(outputs...))
	}

	if len(r.options.Domain) > 0 {
		domainsReader := strings.NewReader(strings.Join(r.options.Domain, "\n"))
		return r.EnumerateMultipleDomainsWithCtx(ctx, domainsReader, outputs)
	}

	// If we have multiple domains as input,
	if r.options.DomainsFile != "" {
		f, err := os.Open(r.options.DomainsFile)
		if err != nil {
			return err
		}
		err = r.EnumerateMultipleDomainsWithCtx(ctx, f, outputs)
		if closeErr := f.Close(); closeErr != nil {
			gologger.Error().Msgf("Error closing file %s: %s", r.options.DomainsFile, closeErr)
		}
		return err
	}

	// If we have STDIN input, treat it as multiple domains
	if r.options.Stdin {
		return r.EnumerateMultipleDomainsWithCtx(ctx, os.Stdin, outputs)
	}
	return nil
}

// EnumerateMultipleDomains wraps EnumerateMultipleDomainsWithCtx with an empty context
func (r *Runner) EnumerateMultipleDomains(reader io.Reader, writers []io.Writer) error {
	ctx, _ := contextutil.WithValues(context.Background(), contextutil.ContextArg("All"), contextutil.ContextArg(strconv.FormatBool(r.options.All)))
	return r.EnumerateMultipleDomainsWithCtx(ctx, reader, writers)
}

// EnumerateMultipleDomainsWithCtx enumerates at most Threads domains concurrently.
// Completed domains are written together; domain output order is unspecified.
func (r *Runner) EnumerateMultipleDomainsWithCtx(ctx context.Context, reader io.Reader, writers []io.Writer) (err error) {
	if r.options.Threads < 0 {
		return errors.New("threads must not be negative")
	}
	// SDK callers historically could leave Threads unset for passive enumeration.

	workers := max(1, r.options.Threads)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	limiter, err := r.passiveAgent.NewRateLimiter(ctx, r.options.RateLimit, r.rateLimit)
	if err != nil {
		return fmt.Errorf("create batch rate limiter: %w", err)
	}
	defer func() {
		if closeErr := limiter.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close batch rate limiter: %w", closeErr))
		}
	}()

	batch := *r
	options := *r.options
	batch.options = &options
	batch.sharedRateLimiter = limiter
	batch.outputMu = &sync.Mutex{}
	batch.domainOutput = true

	if options.RemoveWildcard {
		batch.resolverClient = r.resolverClient.WithConcurrencyLimit(workers)
	}

	if callback := options.ResultCallback; callback != nil {
		options.ResultCallback = func(entry *resolve.HostEntry) {
			batch.outputMu.Lock()
			defer batch.outputMu.Unlock()
			callback(entry)
		}
	}

	var sharedFile *os.File
	defer func() {
		if sharedFile != nil {
			err = errors.Join(err, sharedFile.Close())
		}
	}()

	jobs := make(chan string)

	var wg sync.WaitGroup
	var firstError error
	var errorOnce sync.Once

	fail := func(err error) {
		errorOnce.Do(func() { firstError = err; cancel() })
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				if ctx.Err() != nil {
					return
				}

				worker := batch
				worker.passiveAgent = r.newPassiveAgent()

				if _, err := worker.EnumerateSingleDomainWithCtx(ctx, domain, writers); err != nil {
					fail(err)
					return
				}
			}
		}()
	}

	scanner := bufio.NewScanner(reader)
	// One enumeration per distinct domain: the same domain listed twice, or
	// spelled differently ("Example.COM." and "example.com"), would otherwise
	// spend the provider quota again and write every host again.
	seen := make(map[string]struct{})

scan:
	for ctx.Err() == nil && scanner.Scan() {
		// sourceSubdomain also drops a port ("example.com:8443"), which
		// preprocessDomain keeps because resolvers need theirs
		domain := sourceSubdomain(preprocessDomain(scanner.Text()))
		// Each normalization trims one root dot, so "example.com..." still ends
		// with one here. Trim them all: the dedupe key and the domain the worker
		// enumerates have to be the same name.
		domain = strings.TrimRight(domain, ".")
		if domain == "" || (options.ExcludeIps && isIP(domain)) {
			continue
		}
		if _, duplicate := seen[domain]; duplicate {
			gologger.Debug().Msgf("Skipping already enumerated domain %s", domain)
			continue
		}
		seen[domain] = struct{}{}

		// Validate destinations before spending provider requests. Open the shared
		// output only after the first accepted domain so empty input has no effects.
		if options.OutputFile != "" && sharedFile == nil {
			if err = checkNotInputList(options.DomainsFile, options.OutputFile); err == nil {
				sharedFile, err = NewOutputWriter(options.JSON).createFile(options.OutputFile, true)
			}
			if err != nil {
				fail(err)
				break
			}

			writers = append(append([]io.Writer(nil), writers...), sharedFile)
			batch.domainOutput = false
		} else if options.OutputFile == "" && options.OutputDirectory != "" {
			suffix := ".txt"
			if options.JSON {
				suffix = ".json"
			}

			name := path.Join(options.OutputDirectory, domain+suffix)
			if err := checkNotInputList(options.DomainsFile, name); err != nil {
				fail(err)
				break
			}

			batch.outputMu.Lock()

			file, openErr := NewOutputWriter(options.JSON).createFile(name, true)
			if openErr == nil {
				openErr = file.Close()
			}

			batch.outputMu.Unlock()

			if openErr != nil {
				fail(openErr)
				break
			}
		}

		select {
		case <-ctx.Done():
			break scan
		case jobs <- domain:
		}
	}

	if err := scanner.Err(); err != nil {
		fail(fmt.Errorf("read domains: %w", err))
	}

	close(jobs)
	wg.Wait()

	if firstError != nil {
		return firstError
	}

	return ctx.Err()
}

// isIP reports whether s is an IP address, also with a port, userinfo, or in
// brackets.
func isIP(s string) bool {
	if idx := strings.LastIndex(s, "@"); idx != -1 {
		s = s[idx+1:]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return isLegacyIPv4(s)
}

// isLegacyIPv4 reports whether s is an IPv4 address in a form common tools
// accept but netip.ParseAddr rejects, such as zero-padded octets, 127.1, or a
// single 32-bit integer.
func isLegacyIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return false
	}
	lastBits := 32 - 8*(len(parts)-1)
	for i, part := range parts {
		if part == "" {
			return false
		}
		bits := 8
		if i == len(parts)-1 {
			bits = lastBits
		}
		if _, err := strconv.ParseUint(part, 10, bits); err != nil {
			return false
		}
	}
	return true
}

// checkNotInputList reports an error when the results would go to the list being read.
func checkNotInputList(list, output string) error {
	in, err := os.Stat(list)
	if err != nil {
		return nil
	}
	if out, err := os.Stat(output); err == nil && os.SameFile(in, out) {
		return fmt.Errorf("output file %s is the input list", output)
	}
	return nil
}
