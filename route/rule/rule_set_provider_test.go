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

type countingErrorLogger struct {
	logger.ContextLogger
	errors atomic.Int32
}

func (l *countingErrorLogger) Error(args ...any) {
	l.errors.Add(1)
}

func (l *countingErrorLogger) ErrorContext(_ context.Context, args ...any) {
	l.errors.Add(1)
}

func newTestRemoteRuleSet(t *testing.T, transport roundTripFunc) *RemoteRuleSet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = filemanager.WithDefault(ctx, "", t.TempDir(), os.Getuid(), os.Getgid())
	ruleSet := &RemoteRuleSet{
		ctx:    ctx,
		cancel: cancel,
		logger: logger.NOP(),
		tag:    t.Name(),
		url:    "https://example.com/rules.json",
		options: option.RuleSet{
			Type:   C.RuleSetTypeRemote,
			Format: C.RuleSetFormatSource,
		},
		httpClient: &http.Client{Transport: transport},
	}
	ruleSet.content.Store(&ruleSetContent{})
	return ruleSet
}

func TestRuleSetUpdaterDefersScheduledUpdateAfterManualUpdate(t *testing.T) {
	t.Parallel()

	fetchTimes := make(chan time.Time, 4)
	ruleSet := newTestRemoteRuleSet(t, func(req *http.Request) (*http.Response, error) {
		fetchTimes <- time.Now()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"version":4,"rules":[{"domain":["example.com"]}]}`)),
		}, nil
	})
	ruleSet.updateInterval = 250 * time.Millisecond
	ruleSet.lastUpdated = time.Now().Add(-100 * time.Millisecond)

	updater := NewRuleSetUpdater(ruleSet.ctx, logger.NOP(), []adapter.RuleSet{ruleSet})
	require.NotNil(t, updater)
	updater.Start()
	defer updater.Close()

	// Manual update refreshes UpdatedAt before the original 150ms deadline.
	require.NoError(t, ruleSet.Update())
	<-fetchTimes
	manualUpdatedAt := ruleSet.UpdatedAt()

	// Next scheduled update must not fire before the full deferred interval elapses.
	select {
	case scheduledAt := <-fetchTimes:
		require.False(t, scheduledAt.Before(manualUpdatedAt.Add(ruleSet.updateInterval)))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for deferred scheduled update")
	}
}

func TestRemoteRuleSetUpdateOnceSkipsErrorLogWhenUpdating(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	errLogger := &countingErrorLogger{ContextLogger: logger.NOP()}
	ruleSet := newTestRemoteRuleSet(t, func(req *http.Request) (*http.Response, error) {
		close(started)
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"version":4,"rules":[{"domain":["example.com"]}]}`)),
		}, nil
	})
	ruleSet.logger = errLogger

	updateErr := make(chan error, 1)
	go func() {
		updateErr <- ruleSet.Update()
	}()

	<-started
	require.False(t, ruleSet.updateOnce())
	require.Zero(t, errLogger.errors.Load())

	close(release)
	require.NoError(t, <-updateErr)
}

func TestRemoteRuleSetFetchTimeoutAndRecovery(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	ruleSet := newTestRemoteRuleSet(t, func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		require.True(t, ok)
		require.WithinDuration(t, time.Now().Add(defaultRuleSetFetchTimeout), deadline, 5*time.Second)
		if attempts.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"version":4,"rules":[{"domain":["example.com"]}]}`)),
		}, nil
	})

	require.ErrorIs(t, ruleSet.Update(), context.DeadlineExceeded)
	require.NoError(t, ruleSet.Update())
	require.EqualValues(t, 1, ruleSet.RuleCount())
}

type stubRuleSetCacheFile struct {
	adapter.CacheFile
	saves atomic.Int32
}

func (c *stubRuleSetCacheFile) SaveRuleSet(tag string, set *adapter.SavedBinary) error {
	c.saves.Add(1)
	return nil
}

func TestRemoteRuleSetClosePreventsPostCloseCommit(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	var requests atomic.Int32
	ruleSet := newTestRemoteRuleSet(t, func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		close(started)
		<-release
		// Return a buffered 200 OK body even after ctx was canceled so we verify
		// post-response guards prevent committing rules, callbacks, or cache writes.
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Etag": []string{`"v1"`}},
			Body:       io.NopCloser(strings.NewReader(`{"version":4,"rules":[{"domain":["example.com"]}]}`)),
		}, nil
	})
	cacheFile := &stubRuleSetCacheFile{}
	ruleSet.cacheFile = cacheFile
	ruleSet.IncRef()

	var callbacks atomic.Int32
	ruleSet.RegisterCallback(func(adapter.RuleSet) {
		callbacks.Add(1)
	})

	updateErr := make(chan error, 1)
	go func() {
		updateErr <- ruleSet.Update()
	}()

	<-started
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- ruleSet.Close()
	}()
	require.Eventually(t, func() bool {
		return ruleSet.ctx.Err() != nil
	}, time.Second, time.Millisecond)
	close(release)

	require.ErrorIs(t, <-updateErr, context.Canceled)
	require.NoError(t, <-closeDone)
	require.Empty(t, ruleSet.content.Load().rules)
	require.Zero(t, ruleSet.RuleCount())
	require.Zero(t, callbacks.Load())
	require.Zero(t, cacheFile.saves.Load())

	// Subsequent Update() after Close() must fail immediately without issuing HTTP requests.
	require.ErrorIs(t, ruleSet.Update(), context.Canceled)
	require.Equal(t, int32(1), requests.Load())
}
