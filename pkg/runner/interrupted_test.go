package runner

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
)

type logWriter struct{ strings.Builder }

func (w *logWriter) Write(data []byte, _ levels.Level) {
	w.Builder.Write(append(data, '\n'))
}

func TestEnumerateNamesSourcesStoppedByMaxTime(t *testing.T) {
	for _, tt := range []struct {
		name        string
		delay       time.Duration
		cancelAfter time.Duration
		want        string
	}{
		{name: "finished in time", delay: time.Minute},
		{name: "stopped by max-time", delay: time.Hour, want: "Results for example.com may be incomplete, -max-time (10m0s) was reached before these sources finished: benchmark-delay"},
		{name: "canceled by the caller", delay: time.Hour, cancelAfter: time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := &logWriter{}
			gologger.DefaultLogger.SetWriter(logs)
			t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })

			synctest.Test(t, func(t *testing.T) {
				source := &delayedSource{delay: tt.delay}
				passive.NameSourceMap[source.Name()] = source
				defer delete(passive.NameSourceMap, source.Name())
				r := &Runner{
					options:      &Options{Threads: 1, Timeout: 1, MaxEnumerationTime: 10},
					passiveAgent: passive.New([]string{source.Name()}, nil, false, false),
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tt.cancelAfter > 0 {
					time.AfterFunc(tt.cancelAfter, cancel)
				}

				_, err := r.EnumerateSingleDomainWithCtx(ctx, "example.com", []io.Writer{io.Discard})
				require.NoError(t, err)
			})

			if tt.want == "" {
				require.NotContains(t, logs.String(), "may be incomplete")
			} else {
				require.Contains(t, logs.String(), tt.want)
			}
		})
	}
}
