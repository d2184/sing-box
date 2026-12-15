package group

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	adapterOutbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"

	"github.com/stretchr/testify/require"
)

func TestURLTestDeduplicatesSameLeafAndURLAcrossNestedGroups(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	leaf := &recursiveURLTestOutbound{tag: "leaf"}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	firstGroup := newURLTestForRecursiveTest("first", server.URL, manager, history, leaf)
	secondGroup := newURLTestForRecursiveTest("second", server.URL, manager, history, leaf)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[firstGroup.Tag()] = firstGroup
	manager.outbounds[secondGroup.Tag()] = secondGroup

	result := URLTestOutbounds(context.Background(), manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{firstGroup, secondGroup}, "", time.Hour, true)

	require.EqualValues(t, 1, leaf.dialCount.Load())
	require.EqualValues(t, 1, requests.Load())
	require.Contains(t, result, leaf.tag)
	require.Contains(t, result, firstGroup.Tag())
	require.Contains(t, result, secondGroup.Tag())
}

func TestURLTestDoesNotDeduplicateDifferentURLs(t *testing.T) {
	var firstRequests atomic.Int32
	firstServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		firstRequests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer firstServer.Close()
	var secondRequests atomic.Int32
	secondServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		secondRequests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer secondServer.Close()

	leaf := &recursiveURLTestOutbound{tag: "leaf"}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	firstGroup := newURLTestForRecursiveTest("first", firstServer.URL, manager, history, leaf)
	secondGroup := newURLTestForRecursiveTest("second", secondServer.URL, manager, history, leaf)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[firstGroup.Tag()] = firstGroup
	manager.outbounds[secondGroup.Tag()] = secondGroup

	URLTestOutbounds(context.Background(), manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{firstGroup, secondGroup}, "", time.Hour, true)

	require.EqualValues(t, 2, leaf.dialCount.Load())
	require.EqualValues(t, 1, firstRequests.Load())
	require.EqualValues(t, 1, secondRequests.Load())
}

func TestURLTestReusedResultDoesNotUpdateHistory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	for _, test := range []struct {
		name string
		link string
	}{
		{name: "success", link: server.URL},
		{name: "failure", link: "://invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, _ := urlTestSessionFromContext(context.Background())
			leaf := &recursiveURLTestOutbound{tag: "leaf"}
			history := urltest.NewHistoryStorage()
			logger := log.NewNOPFactory().Logger()
			outbounds := []adapter.Outbound{leaf}
			initial := &adapter.URLTestHistory{Time: time.Now(), Delay: 123}
			history.StoreURLTestHistory(leaf.tag, initial)

			first := URLTestOutbounds(ctx, nil, history, logger, outbounds, test.link, 0, true)
			if test.name == "success" {
				require.Contains(t, first, leaf.tag)
				require.NotSame(t, initial, history.LoadURLTestHistory(leaf.tag))
			} else {
				require.Empty(t, first)
				require.Nil(t, history.LoadURLTestHistory(leaf.tag))
			}
			updated := &adapter.URLTestHistory{Time: time.Now(), Delay: 456}
			history.StoreURLTestHistory(leaf.tag, updated)
			second := URLTestOutbounds(ctx, nil, history, logger, outbounds, test.link, 0, true)
			require.Equal(t, first, second)
			require.Same(t, updated, history.LoadURLTestHistory(leaf.tag))
		})
	}
}

func TestURLTestConcurrentReusedResultUpdatesHistoryOnce(t *testing.T) {
	for _, test := range []struct {
		name    string
		failure bool
	}{
		{name: "success"},
		{name: "failure", failure: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()

			started := make(chan struct{})
			release := make(chan struct{})
			leaf := &recursiveURLTestOutbound{tag: "leaf", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if test.failure {
					return nil, errors.New("dial failed")
				}
				return (&net.Dialer{}).DialContext(ctx, network, destination.String())
			}}
			history := urltest.NewHistoryStorage()
			history.StoreURLTestHistory(leaf.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 123})
			subscriber := observable.NewSubscriber[struct{}](16)
			history.AddUpdateHook(subscriber)
			notifications, _ := subscriber.Subscription()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx, _ = urlTestSessionFromContext(ctx)
			const callers = 5
			results := make(chan map[string]uint16, callers)
			invoke := func() {
				results <- URLTestOutbounds(ctx, nil, history, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, server.URL, 0, true)
			}
			go invoke()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("test did not start")
			}
			ready := make(chan struct{}, callers-1)
			for range callers - 1 {
				go func() {
					ready <- struct{}{}
					invoke()
				}()
			}
			for range callers - 1 {
				<-ready
			}
			close(release)
			for range callers {
				select {
				case result := <-results:
					if test.failure {
						require.Empty(t, result)
					} else {
						require.Contains(t, result, leaf.tag)
					}
				case <-ctx.Done():
					t.Fatal("test did not finish")
				}
			}
			require.EqualValues(t, 1, leaf.dialCount.Load())
			require.Len(t, notifications, 1)
			if test.failure {
				require.Nil(t, history.LoadURLTestHistory(leaf.tag))
			} else {
				require.NotNil(t, history.LoadURLTestHistory(leaf.tag))
			}
		})
	}
}

func TestURLTestCancellationPreservesHistory(t *testing.T) {
	started := make(chan struct{})
	leaf := &recursiveURLTestOutbound{tag: "leaf", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	history := urltest.NewHistoryStorage()
	initial := &adapter.URLTestHistory{Time: time.Now(), Delay: 123}
	history.StoreURLTestHistory(leaf.tag, initial)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		URLTestOutbounds(ctx, nil, history, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, "http://example.com", 0, true)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("test did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("test did not stop after cancellation")
	}
	require.Same(t, initial, history.LoadURLTestHistory(leaf.tag))
}

func TestURLTestNotifiesOnceForMultipleLeaves(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	leaf1 := &recursiveURLTestOutbound{tag: "leaf1"}
	leaf2 := &recursiveURLTestOutbound{tag: "leaf2"}
	leaf3 := &recursiveURLTestOutbound{tag: "leaf3", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(leaf3.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 50})
	subscriber := observable.NewSubscriber[struct{}](16)
	history.AddUpdateHook(subscriber)
	notifications, _ := subscriber.Subscription()

	subGroup := newURLTestForRecursiveTest("sub", server.URL, manager, history, leaf1, leaf2)
	rootGroup := newURLTestForRecursiveTest("root", server.URL, manager, history, subGroup, leaf3)
	manager.outbounds[leaf1.tag] = leaf1
	manager.outbounds[leaf2.tag] = leaf2
	manager.outbounds[leaf3.tag] = leaf3
	manager.outbounds[subGroup.Tag()] = subGroup
	manager.outbounds[rootGroup.Tag()] = rootGroup

	result, err := rootGroup.URLTest(context.Background())
	require.NoError(t, err)
	require.Contains(t, result, leaf1.tag)
	require.Contains(t, result, leaf2.tag)
	require.Contains(t, result, subGroup.Tag())
	require.NotContains(t, result, leaf3.tag)
	require.Nil(t, history.LoadURLTestHistory(leaf3.tag))
	require.Len(t, notifications, 1)
}

func TestURLTestDeduplicatesDiamondNestedGroups(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	leaf := &recursiveURLTestOutbound{tag: "leaf", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, destination.String())
	}}
	fallback := &recursiveURLTestOutbound{tag: "fallback", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("fallback unavailable")
	}}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	sharedGroup := &hookedRecursiveURLTestGroup{
		URLTest: newURLTestForRecursiveTest("shared", server.URL, manager, history, leaf),
	}
	firstGroup := newURLTestForRecursiveTest("first", server.URL, manager, history, fallback, sharedGroup)
	secondGroup := newURLTestForRecursiveTest("second", server.URL, manager, history, fallback, sharedGroup)
	firstGroup.group.selectedOutboundTCP.Store(fallback)
	secondGroup.group.selectedOutboundTCP.Store(fallback)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[fallback.tag] = fallback
	manager.outbounds[sharedGroup.Tag()] = sharedGroup
	manager.outbounds[firstGroup.Tag()] = firstGroup
	manager.outbounds[secondGroup.Tag()] = secondGroup

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan map[string]uint16, 1)
	go func() {
		done <- URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{firstGroup, secondGroup}, "", time.Hour, true)
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("test did not start")
	}
	close(release)
	var result map[string]uint16
	select {
	case result = <-done:
	case <-ctx.Done():
		t.Fatal("test did not finish")
	}
	require.EqualValues(t, 1, sharedGroup.calls.Load())
	require.EqualValues(t, 1, leaf.dialCount.Load())
	require.Contains(t, result, leaf.tag)
	require.Contains(t, result, sharedGroup.Tag())
	require.Contains(t, result, firstGroup.Tag())
	require.Contains(t, result, secondGroup.Tag())
	require.Same(t, leaf, sharedGroup.Selected(N.NetworkTCP))
	require.Same(t, sharedGroup, firstGroup.Selected(N.NetworkTCP))
	require.Same(t, sharedGroup, secondGroup.Selected(N.NetworkTCP))
}

func TestURLTestDeduplicatesEmptyAndDefaultURL(t *testing.T) {
	leaf := &recursiveURLTestOutbound{tag: "leaf", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	firstGroup := newURLTestForRecursiveTest("first", "", manager, history, leaf)
	secondGroup := newURLTestForRecursiveTest("second", urltest.DefaultURL, manager, history, leaf)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[firstGroup.Tag()] = firstGroup
	manager.outbounds[secondGroup.Tag()] = secondGroup

	URLTestOutbounds(context.Background(), manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{firstGroup, secondGroup}, "", time.Hour, true)

	require.EqualValues(t, 1, leaf.dialCount.Load())
}

func TestURLTestSessionPanicReturnsErrorToWaiters(t *testing.T) {
	_, session := urlTestSessionFromContext(context.Background())
	key := urlTestSessionKey{tag: "leaf", link: urltest.DefaultURL}
	started := make(chan struct{})
	release := make(chan struct{})
	panicked := make(chan any, 1)
	go func() {
		defer func() {
			panicked <- recover()
		}()
		session.test(context.Background(), key, func() urlTestResult {
			close(started)
			<-release
			panic("boom")
		})
	}()
	<-started
	waiterResult := make(chan urlTestResult, 1)
	go func() {
		waiterResult <- session.test(context.Background(), key, func() urlTestResult {
			t.Error("waiter should not execute test")
			return urlTestResult{}
		})
	}()
	close(release)
	require.Equal(t, "boom", <-panicked)
	result := <-waiterResult
	require.Error(t, result.err)
}

func TestURLTestCancellationReturnsEmptyGroupResult(t *testing.T) {
	started := make(chan struct{})
	leaf := &recursiveURLTestOutbound{tag: "leaf", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	initial := &adapter.URLTestHistory{Time: time.Now(), Delay: 123}
	history.StoreURLTestHistory(leaf.tag, initial)
	subGroup := newURLTestForRecursiveTest("sub", "http://example.com", manager, history, leaf)
	subGroup.group.selectedOutboundTCP.Store(leaf)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[subGroup.Tag()] = subGroup

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan map[string]uint16, 1)
	go func() {
		done <- URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{subGroup}, "", time.Hour, true)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("test did not start")
	}
	cancel()
	var result map[string]uint16
	select {
	case result = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("test did not stop after cancellation")
	}
	require.Empty(t, result)
	require.Same(t, initial, history.LoadURLTestHistory(leaf.tag))
}

func TestURLTestPartialTimeoutPreservesCompletedNestedResults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	t.Run("partial_leaves_in_nested_group", func(t *testing.T) {
		fastStarted := make(chan struct{})
		slowStarted := make(chan struct{})
		fastLeaf := &recursiveURLTestOutbound{tag: "fast", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			close(fastStarted)
			return (&net.Dialer{}).DialContext(ctx, network, destination.String())
		}}
		slowLeaf := &recursiveURLTestOutbound{tag: "slow", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			close(slowStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		history := urltest.NewHistoryStorage()
		initialSlow := &adapter.URLTestHistory{Time: time.Now(), Delay: 123}
		history.StoreURLTestHistory(slowLeaf.tag, initialSlow)
		subGroup := newURLTestForRecursiveTest("sub", server.URL, manager, history, fastLeaf, slowLeaf)
		subGroup.group.selectedOutboundTCP.Store(slowLeaf)
		manager.outbounds[fastLeaf.tag] = fastLeaf
		manager.outbounds[slowLeaf.tag] = slowLeaf
		manager.outbounds[subGroup.Tag()] = subGroup

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ctx, session := urlTestSessionFromContext(ctx)
		done := make(chan map[string]uint16, 1)
		go func() {
			done <- URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{subGroup}, "", time.Hour, true)
		}()
		select {
		case <-fastStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("fast leaf did not start")
		}
		session.access.Lock()
		fastCall := session.calls[urlTestSessionKey{tag: fastLeaf.tag, link: server.URL}]
		session.access.Unlock()
		require.NotNil(t, fastCall)
		select {
		case <-fastCall.done:
		case <-time.After(5 * time.Second):
			t.Fatal("fast leaf did not finish")
		}
		select {
		case <-slowStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("slow leaf did not start")
		}
		cancel()
		var result map[string]uint16
		select {
		case result = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("test did not stop after cancellation")
		}
		require.Contains(t, result, fastLeaf.tag)
		require.NotContains(t, result, slowLeaf.tag)
		require.NotContains(t, result, subGroup.Tag())
		require.Same(t, initialSlow, history.LoadURLTestHistory(slowLeaf.tag))
	})

	t.Run("completed_nested_group_with_hanging_sibling", func(t *testing.T) {
		groupDone := make(chan struct{})
		hangingStarted := make(chan struct{})
		fastLeaf := &recursiveURLTestOutbound{tag: "fast"}
		hangingLeaf := &recursiveURLTestOutbound{tag: "hanging", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			close(hangingStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		history := urltest.NewHistoryStorage()
		completedGroup := &hookedRecursiveURLTestGroup{
			URLTest: newURLTestForRecursiveTest("completed", server.URL, manager, history, fastLeaf),
			onExit: func() {
				close(groupDone)
			},
		}
		manager.outbounds[fastLeaf.tag] = fastLeaf
		manager.outbounds[hangingLeaf.tag] = hangingLeaf
		manager.outbounds[completedGroup.Tag()] = completedGroup

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan map[string]uint16, 1)
		go func() {
			done <- URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{completedGroup, hangingLeaf}, server.URL, time.Hour, true)
		}()
		select {
		case <-groupDone:
		case <-time.After(5 * time.Second):
			t.Fatal("completed group did not finish")
		}
		select {
		case <-hangingStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("hanging leaf did not start")
		}
		cancel()
		var result map[string]uint16
		select {
		case result = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("test did not stop after cancellation")
		}
		require.Contains(t, result, fastLeaf.tag)
		require.Contains(t, result, completedGroup.Tag())
		require.NotContains(t, result, hangingLeaf.tag)
	})
}

func TestURLTestCheckOutboundsSkipsGroupInPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	leaf := &recursiveURLTestOutbound{tag: "leaf"}
	manager := &recursiveURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	firstGroup := newURLTestForRecursiveTest("first", server.URL, manager, history)
	secondGroup := newURLTestForRecursiveTest("second", server.URL, manager, history, leaf, firstGroup)
	firstGroup.group.storeOutbounds([]adapter.Outbound{secondGroup, leaf})
	firstGroup.group.selectedOutboundTCP.Store(leaf)
	firstGroup.group.selectedOutboundUDP.Store(leaf)
	manager.outbounds[leaf.tag] = leaf
	manager.outbounds[firstGroup.Tag()] = firstGroup
	manager.outbounds[secondGroup.Tag()] = secondGroup

	ctx, session := urlTestSessionFromContext(context.Background())
	firstGroup.group.CheckOutbounds(ctx, true)

	require.EqualValues(t, 1, leaf.dialCount.Load())
	require.NotContains(t, session.groupCalls, urlTestGroupSessionKey{tag: firstGroup.Tag(), force: true})
	require.Contains(t, session.groupCalls, urlTestGroupSessionKey{tag: secondGroup.Tag(), force: true})
}

func TestURLTestSelectionKeepsCurrentWithinTolerance(t *testing.T) {
	current := &recursiveURLTestOutbound{tag: "current"}
	candidate := &recursiveURLTestOutbound{tag: "candidate"}
	manager := &recursiveURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
		current.tag:   current,
		candidate.tag: candidate,
	}}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(current.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	history.StoreURLTestHistory(candidate.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 60})
	group := &URLTestGroup{
		outbound:  manager,
		outbounds: []adapter.Outbound{current, candidate},
		history:   history,
		tolerance: 50,
	}
	group.selectedOutboundTCP.Store(current)

	selected, available := group.Select(N.NetworkTCP)
	require.True(t, available)
	require.Same(t, current, selected)

	history.StoreURLTestHistory(candidate.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 49})
	selected, available = group.Select(N.NetworkTCP)
	require.True(t, available)
	require.Same(t, candidate, selected)
}

type recursiveURLTestOutbound struct {
	adapter.Outbound
	tag       string
	dialCount atomic.Int32
	dial      func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o *recursiveURLTestOutbound) Tag() string {
	return o.tag
}

func (o *recursiveURLTestOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP}
}

func (o *recursiveURLTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dialCount.Add(1)
	if o.dial != nil {
		return o.dial(ctx, network, destination)
	}
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

type recursiveURLTestOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *recursiveURLTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

type hookedRecursiveURLTestGroup struct {
	*URLTest
	calls  atomic.Int32
	onExit func()
}

func (g *hookedRecursiveURLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	g.calls.Add(1)
	result, err := g.URLTest.urlTest(ctx, force)
	if g.onExit != nil {
		g.onExit()
	}
	return result, err
}

func newURLTestForRecursiveTest(tag string, link string, manager adapter.OutboundManager, history *urltest.HistoryStorage, outbounds ...adapter.Outbound) *URLTest {
	memberTags := make([]string, 0, len(outbounds))
	for _, member := range outbounds {
		memberTags = append(memberTags, member.Tag())
	}
	group := &URLTestGroup{
		tag:            tag,
		ctx:            context.Background(),
		outbound:       manager,
		logger:         log.NewNOPFactory().Logger(),
		outbounds:      outbounds,
		link:           link,
		interval:       time.Hour,
		history:        history,
		interruptGroup: interrupt.NewGroup(),
	}
	return &URLTest{
		Adapter: adapterOutbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, memberTags),
		group:   group,
	}
}
