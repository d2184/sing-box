package rule

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestLocalRuleSetMetadataAndCleanup(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	content := `{"version":4,"rules":[{"domain":["a.example"]},{"domain":["b.example"]}]}`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	modTime := time.Date(2026, 4, 23, 10, 0, 0, 0, time.UTC)
	require.NoError(t, os.Chtimes(path, modTime, modTime))

	ctx := filemanager.WithDefault(context.Background(), "", dir, os.Getuid(), os.Getgid())
	ruleSet, err := NewLocalRuleSet(ctx, logger.NOP(), "local-test", option.RuleSet{
		Format: C.RuleSetFormatSource,
		LocalOptions: option.LocalRuleSet{
			Path: path,
		},
	})
	require.NoError(t, err)
	require.Equal(t, C.RuleSetTypeLocal, ruleSet.Type())
	require.Equal(t, C.RuleSetFormatSource, ruleSet.Format())
	require.EqualValues(t, 2, ruleSet.RuleCount())
	require.True(t, modTime.Equal(ruleSet.UpdatedAt()))

	ruleSet.Cleanup()
	require.Empty(t, ruleSet.content.Load().rules)
	require.EqualValues(t, 2, ruleSet.RuleCount())
}

func TestRemoteRuleSetUpdateCleanupCallbackAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = filemanager.WithDefault(ctx, "", t.TempDir(), os.Getuid(), os.Getgid())

	started := make(chan struct{})
	release := make(chan struct{})
	var firstRequest atomic.Bool
	firstRequest.Store(true)

	ruleSet := &RemoteRuleSet{
		ctx:    ctx,
		cancel: cancel,
		logger: logger.NOP(),
		tag:    "remote-test",
		url:    "https://example.com/rules.json",
		options: option.RuleSet{
			Type:   C.RuleSetTypeRemote,
			Format: C.RuleSetFormatSource,
		},
		httpClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if firstRequest.Swap(false) {
					close(started)
					<-release
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Etag": []string{`"v1"`}},
					Body:       io.NopCloser(strings.NewReader(`{"version":4,"rules":[{"domain":["example.com"]},{"domain":["example.org"]}]}`)),
				}, nil
			}),
		},
	}
	ruleSet.content.Store(&ruleSetContent{})

	var callbackUpdatedAt time.Time
	ruleSet.RegisterCallback(func(rs adapter.RuleSet) {
		callbackUpdatedAt = rs.UpdatedAt()
	})

	updateErr := make(chan error, 1)
	go func() {
		updateErr <- ruleSet.Update()
	}()

	<-started
	require.ErrorContains(t, ruleSet.Update(), "rule-set is updating")
	close(release)
	require.NoError(t, <-updateErr)

	require.False(t, callbackUpdatedAt.IsZero())
	require.True(t, callbackUpdatedAt.Equal(ruleSet.UpdatedAt()))
	require.EqualValues(t, 2, ruleSet.RuleCount())
	// refs == 0, so Update() must clean up loaded content while keeping ruleCount.
	require.Empty(t, ruleSet.content.Load().rules)
}
