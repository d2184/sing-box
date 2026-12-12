package remote

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	providerAdapter "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/hash"
	"github.com/sagernet/sing-box/common/httpclient"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type subscriptionCacheStub struct {
	adapter.CacheFile
	saved *adapter.SavedBinary
}

func (c *subscriptionCacheStub) LoadSubscription(string) *adapter.SavedBinary {
	return c.saved
}

func (c *subscriptionCacheStub) SaveSubscription(_ string, value *adapter.SavedBinary) error {
	cp := *value
	cp.Content = append([]byte(nil), value.Content...)
	cp.URLHash = append([]byte(nil), value.URLHash...)
	c.saved = &cp
	return nil
}

type stubNode struct {
	outbound.Adapter
}

func (*stubNode) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unsupported")
}

func (*stubNode) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func newCacheTestProvider(cache adapter.CacheFile, url string) (*ProviderRemote, map[string]string) {
	detours := make(map[string]string)
	registry := outbound.NewRegistry()
	outbound.Register[option.SOCKSOutboundOptions](registry, C.TypeSOCKS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		detours[tag] = options.DialerOptions.Detour.Tag
		return &stubNode{Adapter: outbound.NewAdapter(C.TypeSOCKS, tag, []string{"tcp"}, nil)}, nil
	})
	ctx := service.ContextWith[option.OutboundOptionsRegistry](context.Background(), registry)
	logFactory := log.NewNOPFactory()
	logger := logFactory.NewLogger("test")
	endpoints := endpoint.NewManager(endpoint.NewRegistry())
	outbounds := outbound.NewManager(registry, endpoints, option.OutboundReference{})
	if err := outbounds.Replace(ctx, nil, logger, "new-detour", C.TypeSOCKS, &option.SOCKSOutboundOptions{}); err != nil {
		panic(err)
	}
	return &ProviderRemote{
		Adapter: providerAdapter.NewAdapter(ctx, nil, outbounds, endpoints, logFactory, logger, "prov", C.ProviderTypeRemote, option.ProviderHealthCheckOptions{}),
		ctx:     ctx, logger: logger, url: url, urlHash: sha256.Sum256([]byte(url)), cacheFile: cache,
	}, detours
}

func TestProviderRemoteURLHash(t *testing.T) {
	t.Parallel()

	const providerURL = "https://example.com/provider"
	provider, err := NewProviderRemote(
		context.Background(),
		nil,
		log.NewNOPFactory(),
		"test",
		option.ProviderRemoteOptions{URL: providerURL},
	)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256([]byte(providerURL)), provider.(*ProviderRemote).urlHash)
}

func TestProviderRemoteRejectsCacheFromDifferentURL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	logFactory := log.NewNOPFactory()
	logger := logFactory.NewLogger("test")
	providerURLHash := sha256.Sum256([]byte("https://example.com/new-provider"))
	provider := &ProviderRemote{
		Adapter: providerAdapter.NewAdapter(
			ctx,
			nil,
			nil,
			nil,
			logFactory,
			logger,
			"test",
			C.ProviderTypeRemote,
			option.ProviderHealthCheckOptions{},
		),
		ctx:     ctx,
		logger:  logger,
		urlHash: providerURLHash,
		cacheFile: &subscriptionCacheStub{saved: &adapter.SavedBinary{
			Content: []byte("invalid provider content must not be parsed"),
			URLHash: []byte("different URL hash"),
		}},
	}

	loaded, err := provider.loadCacheFile()
	require.NoError(t, err)
	require.False(t, loaded)
}

func newTestRemoteProviderEnv(t *testing.T, cache adapter.CacheFile) (context.Context, *outbound.Manager, map[string]*option.TrojanOutboundOptions) {
	t.Helper()
	captured := make(map[string]*option.TrojanOutboundOptions)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrojanOutboundOptions) (adapter.Outbound, error) {
		optsCopy := options
		captured[tag] = &optsCopy
		return trojan.NewOutbound(ctx, router, logger, tag, options)
	})
	epReg := endpoint.NewRegistry()
	epMgr := endpoint.NewManager(epReg)
	outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
	ctx := context.Background()
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
	ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
	if cache != nil {
		ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
	}
	return ctx, outMgr, captured
}

func TestProviderRemoteCacheReappliesOverridesAndFilters(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[` +
		`{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}},` +
		`{"type":"trojan","tag":"beta","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"b.example.com"}}` +
		`]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		_, _ = io.WriteString(w, subBody)
	}))
	defer server.Close()

	for _, withPath := range []bool{false, true} {
		name := "cache_file_only"
		if withPath {
			name = "path_and_cache_file"
		}
		t.Run(name, func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			var cachePath string
			if withPath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// First run: bind_interface=eth0, include=alpha.
			ctx1, _, captured1 := newTestRemoteProviderEnv(t, cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:            server.URL,
				Path:           cachePath,
				Include:        (*badoption.Regexp)(regexp.MustCompile("^alpha$")),
				OverrideDialer: &option.OverrideDialerOptions{BindInterface: common.Ptr("eth0")},
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			p1.cacheFile = cache
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Contains(t, captured1, "sub/alpha")
			require.NotContains(t, captured1, "sub/beta")
			require.Equal(t, "eth0", captured1["sub/alpha"].BindInterface)

			// Second run (offline cache restore): bind_interface=en0, include=beta.
			ctx2, _, captured2 := newTestRemoteProviderEnv(t, cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:            server.URL,
				Path:           cachePath,
				Include:        (*badoption.Regexp)(regexp.MustCompile("^beta$")),
				OverrideDialer: &option.OverrideDialerOptions{BindInterface: common.Ptr("en0")},
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			p2.cacheFile = cache
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.NotContains(t, captured2, "sub/alpha")
			require.Contains(t, captured2, "sub/beta")
			require.Equal(t, "en0", captured2["sub/beta"].BindInterface)
		})
	}
}

type stubEndpoint struct {
	endpoint.Adapter
}

func (s *stubEndpoint) Start(adapter.StartStage, *adapter.Scope) error {
	return nil
}

func (s *stubEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (s *stubEndpoint) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestProviderRemoteCacheReappliesEndpointOverride(t *testing.T) {
	t.Parallel()
	const subBody = `{"endpoints":[{"type":"masque-client","tag":"mq","server":"192.0.2.1","server_port":443,"on_demand":true,"tls":{"enabled":true,"server_name":"masque.example.com"}}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		_, _ = io.WriteString(w, subBody)
	}))
	defer server.Close()

	newEndpointEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.MASQUEClientEndpointOptions) {
		captured := make(map[string]*option.MASQUEClientEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.MASQUEClientEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeMASQUEClient, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := context.Background()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, withPath := range []bool{false, true} {
		name := "cache_file_only"
		if withPath {
			name = "path_and_cache_file"
		}
		t.Run(name, func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			var cachePath string
			if withPath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// First fetch: override on_demand=false.
			ctx1, captured1 := newEndpointEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:              server.URL,
				Path:             cachePath,
				OverrideEndpoint: &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			p1.cacheFile = cache
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Contains(t, captured1, "sub/mq")
			require.False(t, captured1["sub/mq"].OnDemand)
			require.NotNil(t, captured1["sub/mq"].TLS)
			require.False(t, captured1["sub/mq"].TLS.Insecure)

			// Offline cache restore with omitted override preserves subscription's original on_demand=true.
			ctx2, captured2 := newEndpointEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			p2.cacheFile = cache
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Contains(t, captured2, "sub/mq")
			require.True(t, captured2["sub/mq"].OnDemand)

			// Offline cache restore with explicit override_endpoint.on_demand=false reapplies false.
			ctx3, captured3 := newEndpointEnv(cache)
			p3Iface, err := NewProviderRemote(ctx3, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:              server.URL,
				Path:             cachePath,
				OverrideEndpoint: &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			})
			require.NoError(t, err)
			p3 := p3Iface.(*ProviderRemote)
			p3.cacheFile = cache
			loaded, err = p3.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Contains(t, captured3, "sub/mq")
			require.False(t, captured3["sub/mq"].OnDemand)
		})
	}
}

func TestProviderRemoteNotModifiedUpdatesPathAndHashTogether(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	var step atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch step.Add(1) {
		case 1:
			w.Header().Set("Etag", `"v1"`)
			w.Header().Set("subscription-userinfo", "upload=1; download=2; total=100; expire=999")
			_, _ = io.WriteString(w, subBody)
		case 2:
			require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
			w.Header().Set("subscription-userinfo", "upload=50; download=60; total=100; expire=999")
			w.WriteHeader(http.StatusNotModified)
		default:
			require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
			// Intentionally omit subscription-userinfo header on 304.
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{}
	cachePath := filepath.Join(t.TempDir(), "sub.json")
	ctx, _, _ := newTestRemoteProviderEnv(t, cache)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.cacheFile = cache
	p.httpClient = server.Client()

	// 1. Initial 200 OK.
	require.NoError(t, p.fetch(ctx, true))
	// 2. 304 with updated subscription-userinfo.
	require.NoError(t, p.fetch(ctx, false))
	require.Equal(t, int64(50), p.SubscriptionInfo().Upload)

	// Restart & reload from disk + cache must validate hash cleanly.
	ctxReload1, _, _ := newTestRemoteProviderEnv(t, cache)
	pReload1Iface, err := NewProviderRemote(ctxReload1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	pReload1 := pReload1Iface.(*ProviderRemote)
	pReload1.cacheFile = cache
	loaded, err := pReload1.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(50), pReload1.SubscriptionInfo().Upload)

	// 3. 304 with omitted subscription-userinfo preserves prior subscription info.
	pReload1.httpClient = server.Client()
	require.NoError(t, pReload1.fetch(ctxReload1, false))
	require.Equal(t, int64(50), pReload1.SubscriptionInfo().Upload)

	// Restart & reload again must still validate hash cleanly and preserve subscription info.
	ctxReload2, _, _ := newTestRemoteProviderEnv(t, cache)
	pReload2Iface, err := NewProviderRemote(ctxReload2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	pReload2 := pReload2Iface.(*ProviderRemote)
	pReload2.cacheFile = cache
	loaded, err = pReload2.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(50), pReload2.SubscriptionInfo().Upload)
}

func TestProviderRemoteNotModifiedWithoutPathPreservesSubscriptionInfo(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	var step atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if step.Add(1) == 1 {
			w.Header().Set("Etag", `"v1"`)
			w.Header().Set("subscription-userinfo", "upload=7; download=8; total=100; expire=999")
			_, _ = io.WriteString(w, subBody)
			return
		}
		require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{}
	ctx1, _, _ := newTestRemoteProviderEnv(t, cache)
	p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
	require.NoError(t, err)
	p1 := p1Iface.(*ProviderRemote)
	p1.cacheFile = cache
	p1.httpClient = server.Client()
	require.NoError(t, p1.fetch(ctx1, true))
	require.NoError(t, p1.fetch(ctx1, false))
	require.Equal(t, int64(7), p1.SubscriptionInfo().Upload)

	ctx2, _, _ := newTestRemoteProviderEnv(t, cache)
	p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
	require.NoError(t, err)
	p2 := p2Iface.(*ProviderRemote)
	p2.cacheFile = cache
	loaded, err := p2.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(7), p2.SubscriptionInfo().Upload)
}

func TestProviderRemoteLegacyProcessedCacheForcesUnconditionalRefresh(t *testing.T) {
	t.Parallel()
	const rawBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	const legacyProcessed = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true,"server_name":"a.example.com"}}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"old-etag"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", `"old-etag"`)
		_, _ = io.WriteString(w, rawBody)
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{
		saved: &adapter.SavedBinary{
			Content:     []byte(legacyProcessed),
			LastEtag:    `"old-etag"`,
			LastUpdated: time.Now(),
		},
	}
	ctx, _, captured := newTestRemoteProviderEnv(t, cache)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL: server.URL,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.cacheFile = cache
	p.httpClient = server.Client()

	loaded, err := p.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	// Legacy processed cache must drop ETag and lastUpdated so next fetch is unconditional.
	require.Empty(t, p.lastEtag)
	require.True(t, p.lastUpdated.IsZero())

	require.NoError(t, p.fetch(ctx, false))
	require.False(t, captured["sub/alpha"].TLS.Insecure)
	require.Equal(t, `"old-etag"`, p.lastEtag)
}

func TestProviderRemoteRedactURL(t *testing.T) {
	t.Parallel()
	got := redactURL("https://user:secret-pass@sub.example.com:8443/private/token-123?token=abc#frag")
	require.Equal(t, "https://sub.example.com:8443/<redacted>", got)
	require.NotContains(t, got, "secret-pass")
	require.NotContains(t, got, "token-123")
	require.NotContains(t, got, "token=abc")
	require.NotContains(t, got, "frag")
	require.Equal(t, "https://sub.example.com", redactURL("https://sub.example.com"))
	require.Equal(t, "<redacted>", redactURL("://bad-url"))

	// S1: redactURLError must not mutate the original *url.Error and must preserve errors.Is.
	orig := &url.Error{
		Op:  "Get",
		URL: "https://user:pass@sub.example.com/secret/sub?token=orig123",
		Err: context.DeadlineExceeded,
	}
	redacted := redactURLError(orig)
	require.ErrorIs(t, redacted, context.DeadlineExceeded)
	require.Equal(t, "https://user:pass@sub.example.com/secret/sub?token=orig123", orig.URL, "original url.Error must not be mutated")
	require.NotContains(t, redacted.Error(), "pass")
	require.NotContains(t, redacted.Error(), "orig123")

	// Wrapped relative *url.Error and composite error identity.
	sentinelOuter := errors.New("outer failure")
	relURLErr := &url.Error{
		Op:  "Get",
		URL: "/private/sub?token=rel-secret",
		Err: context.DeadlineExceeded,
	}
	wrappedRel := fmt.Errorf("%w: %w", sentinelOuter, relURLErr)
	redactedRel := redactURLError(wrappedRel)
	require.ErrorIs(t, redactedRel, sentinelOuter)
	require.ErrorIs(t, redactedRel, context.DeadlineExceeded)
	require.NotContains(t, redactedRel.Error(), "private/sub")
	require.NotContains(t, redactedRel.Error(), "rel-secret")
	require.Equal(t, "/private/sub?token=rel-secret", relURLErr.URL)

	// Embedded absolute URL containing a legal RFC 3986 single quote in path.
	singleQuoteErr := fmt.Errorf("%w: upstream https://user:pw@sub.example.com/bob's/secret?token=sq-secret failed", sentinelOuter)
	redactedSQ := redactURLError(singleQuoteErr)
	require.ErrorIs(t, redactedSQ, sentinelOuter)
	require.NotContains(t, redactedSQ.Error(), "pw")
	require.NotContains(t, redactedSQ.Error(), "bob's")
	require.NotContains(t, redactedSQ.Error(), "sq-secret")
}

func TestProviderRemoteFetchLimitsTimeoutAndCachePermissions(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			server.Close()
		}()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/secret-path?token=topsecret",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.fetchTimeout = 50 * time.Millisecond
		err = p.fetch(ctx, false)
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotContains(t, err.Error(), "secret-path")
		require.NotContains(t, err.Error(), "topsecret")
	})

	t.Run("invalid_redirect_location_redacted", func(t *testing.T) {
		for _, loc := range []string{
			"http://[::1:secret-redirect-path?token=redir-secret",
			"/relative/secret-redirect%ZZ?token=redir-secret",
			"/relative/secret-redirect?token=redir-secret\x7f",
		} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
			}))
			ctx, _, _ := newTestRemoteProviderEnv(t, nil)
			pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL: server.URL + "/sub-path?token=sub-secret",
			})
			require.NoError(t, err)
			p := pIface.(*ProviderRemote)
			p.httpClient = server.Client()
			err = p.fetch(ctx, false)
			server.Close()
			require.Error(t, err)
			require.NotContains(t, err.Error(), "sub-path")
			require.NotContains(t, err.Error(), "sub-secret")
			require.NotContains(t, err.Error(), "secret-redirect")
			require.NotContains(t, err.Error(), "redir-secret")
		}
	})

	t.Run("content_length_exceeds_limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("a", 2048))
		}))
		defer server.Close()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.maxResponseBytes = 512
		err = p.fetch(ctx, false)
		require.ErrorContains(t, err, "too large")
	})

	t.Run("chunked_body_exceeds_limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			require.True(t, ok)
			for range 10 {
				_, _ = io.WriteString(w, strings.Repeat("b", 128))
				flusher.Flush()
			}
		}))
		defer server.Close()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.maxResponseBytes = 512
		err = p.fetch(ctx, false)
		require.ErrorContains(t, err, "exceeds limit")
	})

	t.Run("cache_file_atomic_mode_0600", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, subBody)
		}))
		defer server.Close()
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "sub.json")
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:  server.URL,
			Path: cachePath,
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))
		info, err := os.Stat(cachePath)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})
}

type testProviderNetworkManager struct {
	adapter.NetworkManager
}

func (m *testProviderNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (m *testProviderNetworkManager) AutoDetectInterface() bool {
	return false
}

func (m *testProviderNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}

func (m *testProviderNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

type testProviderDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (m *testProviderDNSTransportManager) Transports() []adapter.DNSTransport {
	return nil
}

func (m *testProviderDNSTransportManager) Default() adapter.DNSTransport {
	return nil
}

func TestProviderRemoteRedirectStripsSensitiveHeadersAndReferer(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`

	t.Run("cross_origin_redirect_strips_referer_and_managed_headers", func(t *testing.T) {
		var (
			originAuth   string
			originCookie string
			originAPIKey string
			originHost   string

			targetReferer   string
			targetAuth      string
			targetProxyAuth string
			targetCookie    string
			targetAPIKey    string
			targetHost      string
			targetHit       atomic.Bool
		)
		targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHit.Store(true)
			targetReferer = r.Header.Get("Referer")
			targetAuth = r.Header.Get("Authorization")
			targetProxyAuth = r.Header.Get("Proxy-Authorization")
			targetCookie = r.Header.Get("Cookie")
			targetAPIKey = r.Header.Get("X-Api-Key")
			targetHost = r.Host
			_, _ = io.WriteString(w, subBody)
		}))
		defer targetServer.Close()

		originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originAuth = r.Header.Get("Authorization")
			originCookie = r.Header.Get("Cookie")
			originAPIKey = r.Header.Get("X-Api-Key")
			originHost = r.Host
			http.Redirect(w, r, targetServer.URL+"/public-sub.json", http.StatusFound)
		}))
		defer originServer.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		ctx = service.ContextWith[adapter.NetworkManager](ctx, &testProviderNetworkManager{})
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &testProviderDNSTransportManager{})
		transport, err := httpclient.NewTransport(ctx, log.NewNOPFactory().NewLogger("http-client"), "sub-client", option.HTTPClientOptions{
			DisableEmptyDirectCheck: true,
			Headers: badoption.HTTPHeader{
				"Authorization": badoption.Listable[string]{"Bearer super-secret-token"},
				"Cookie":        badoption.Listable[string]{"session=secret-cookie"},
				"X-Api-Key":     badoption.Listable[string]{"secret-api-key"},
				"Host":          badoption.Listable[string]{"origin.example"},
			},
		})
		require.NoError(t, err)
		defer transport.CloseIdleConnections()

		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: originServer.URL + "/secret-sub?token=url-secret-token",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(transport)

		require.NoError(t, p.fetch(ctx, true))
		require.Equal(t, "Bearer super-secret-token", originAuth)
		require.Equal(t, "session=secret-cookie", originCookie)
		require.Equal(t, "secret-api-key", originAPIKey)
		require.Equal(t, "origin.example", originHost)

		require.True(t, targetHit.Load())
		require.Empty(t, targetReferer, "cross-origin redirect must not leak Referer")
		require.Empty(t, targetAuth, "cross-origin redirect must not re-inject managed Authorization")
		require.Empty(t, targetProxyAuth, "cross-origin redirect must not leak Proxy-Authorization")
		require.Empty(t, targetCookie, "cross-origin redirect must not re-inject managed Cookie")
		require.Empty(t, targetAPIKey, "cross-origin redirect must not re-inject managed custom headers")
		require.NotEqual(t, "origin.example", targetHost, "cross-origin redirect must not force origin Host header")
	})

	t.Run("same_origin_redirect_strips_referer_keeps_managed_headers", func(t *testing.T) {
		var (
			finalReferer string
			finalAuth    string
			finalAPIKey  string
		)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			finalReferer = r.Header.Get("Referer")
			finalAuth = r.Header.Get("Authorization")
			finalAPIKey = r.Header.Get("X-Api-Key")
			_, _ = io.WriteString(w, subBody)
		}))
		defer server.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		ctx = service.ContextWith[adapter.NetworkManager](ctx, &testProviderNetworkManager{})
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &testProviderDNSTransportManager{})
		transport, err := httpclient.NewTransport(ctx, log.NewNOPFactory().NewLogger("http-client"), "sub-client", option.HTTPClientOptions{
			DisableEmptyDirectCheck: true,
			Headers: badoption.HTTPHeader{
				"Authorization": badoption.Listable[string]{"Bearer same-origin-token"},
				"X-Api-Key":     badoption.Listable[string]{"same-origin-key"},
			},
		})
		require.NoError(t, err)
		defer transport.CloseIdleConnections()

		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/start?token=url-secret",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(transport)

		require.NoError(t, p.fetch(ctx, true))
		require.Empty(t, finalReferer, "same-origin redirect must still strip Referer")
		require.Equal(t, "Bearer same-origin-token", finalAuth)
		require.Equal(t, "same-origin-key", finalAPIKey)
	})

	t.Run("redirect_loop_limit_enforced_and_redacted", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/loop?token=secret-loop-token", http.StatusFound)
		}))
		defer server.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/loop?token=secret-loop-token",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(server.Client().Transport)

		err = p.fetch(ctx, false)
		require.Error(t, err)
		require.ErrorContains(t, err, "stopped after 10 redirects")
		require.NotContains(t, err.Error(), "secret-loop-token")
	})
}

func TestProviderRemoteRejectsUnexpectedNotModifiedWithoutCache(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub.json")
	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.httpClient = newProviderHTTPClient(server.Client().Transport)

	err = p.fetch(ctx, true)
	require.Error(t, err)
	require.ErrorContains(t, err, "304")
	_, statErr := os.Stat(cachePath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "anomalous 304 without cached content must not create empty cache file")
	require.True(t, p.UpdatedAt().IsZero(), "anomalous 304 must not advance lastUpdated")
}

func TestProviderRemotePathCacheHash(t *testing.T) {
	t.Parallel()

	const etag = `"test"`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=123")
		w.Header().Set("ETag", etag)
		_, _ = io.WriteString(w, `{"outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":1080}]}`)
	}))
	t.Cleanup(server.Close)

	registry := outbound.NewRegistry()
	socks.RegisterOutbound(registry)
	ctx := service.ContextWith[option.OutboundOptionsRegistry](t.Context(), registry)
	logFactory := log.NewNOPFactory()
	dir := t.TempDir()
	path := filepath.Join(dir, "subscription.json")
	cacheOptions := option.CacheFileOptions{Path: filepath.Join(dir, "cache.db")}
	openCache := func() (*cachefile.CacheFile, *adapter.Scope) {
		t.Helper()
		cache := cachefile.New(ctx, logFactory.Logger(), cacheOptions)
		scope := adapter.NewScope(ctx, logFactory.Logger())
		t.Cleanup(func() { require.NoError(t, scope.Close()) })
		require.NoError(t, cache.Start(adapter.StartStateInitialize, scope))
		return cache, scope
	}
	newProvider := func(cache *cachefile.CacheFile, url string) *ProviderRemote {
		t.Helper()
		endpointManager := endpoint.NewManager(endpoint.NewRegistry())
		providerCtx := service.ContextWith[adapter.EndpointManager](ctx, endpointManager)
		providerCtx = service.ContextWith[adapter.OutboundManager](providerCtx, outbound.NewManager(registry, endpointManager, option.OutboundReference{}))
		provider, err := NewProviderRemote(providerCtx, nil, logFactory, "test", option.ProviderRemoteOptions{URL: url, Path: path})
		require.NoError(t, err)
		remote := provider.(*ProviderRemote)
		t.Cleanup(func() { require.NoError(t, remote.Close()) })
		remote.cacheFile = cache
		remote.httpClient = server.Client()
		return remote
	}

	cache, scope := openCache()
	require.NoError(t, newProvider(cache, server.URL).fetch(ctx, true))
	require.NoError(t, scope.Close())
	cache, _ = openCache()

	provider := newProvider(cache, server.URL)
	loaded, err := provider.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, etag, provider.lastEtag)
	require.EqualValues(t, 123, provider.SubscriptionInfo().Upload)

	loaded, err = newProvider(cache, server.URL+"/other").loadCacheFile()
	require.NoError(t, err)
	require.False(t, loaded)

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append(content, '\n'), 0o600))
	loaded, err = newProvider(cache, server.URL).loadCacheFile()
	require.ErrorContains(t, err, "validation failed")
	require.False(t, loaded)
}

func TestProviderRemoteCacheRawNodesAndReloadOptions(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[` +
		`{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080},` +
		`{"type":"socks","tag":"B","server":"127.0.0.1","server_port":1081,"detour":"original"}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, subscription)
	}))
	defer server.Close()

	for _, usePath := range []bool{false, true} {
		t.Run(map[bool]string{false: "database", true: "file"}[usePath], func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			first, _ := newCacheTestProvider(cache, server.URL)
			notifications := 0
			first.RegisterCallback(func(string) error {
				notifications++
				return nil
			})
			if usePath {
				first.path = filepath.Join(t.TempDir(), "cache.json")
			}
			first.httpClient = server.Client()
			first.include = regexp.MustCompile(`^A$`)
			require.NoError(t, first.fetch(context.Background(), true))
			require.Equal(t, 1, notifications)
			require.NotNil(t, cache.saved)
			content := cache.saved.Content
			if usePath {
				var err error
				content, err = os.ReadFile(first.path)
				require.NoError(t, err)
			}
			require.Contains(t, string(content), `"tag":"B"`)
			require.Contains(t, string(content), `"detour":"original"`)

			second, detours := newCacheTestProvider(cache, server.URL)
			second.path = first.path
			second.include = regexp.MustCompile(`^B$`)
			detour := option.OutboundReference{Tag: "new-detour"}
			second.overrideDialer = &option.OverrideDialerOptions{Detour: &detour}
			loaded, err := second.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			_, found := second.Outbound("prov/A")
			require.False(t, found)
			_, found = second.Outbound("prov/B")
			require.True(t, found)
			require.Equal(t, detour.Tag, detours["prov/B"])
		})
	}
}

func TestProviderRemoteFilteredDetour(t *testing.T) {
	const subscription = `{"outbounds":[` +
		`{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080,"detour":"B"},` +
		`{"type":"socks","tag":"B","server":"127.0.0.1","server_port":1081}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, subscription)
	}))
	defer server.Close()
	cache := &subscriptionCacheStub{}
	provider, _ := newCacheTestProvider(cache, server.URL)
	provider.httpClient = server.Client()
	provider.include = regexp.MustCompile(`^A$`)
	detour := option.OutboundReference{Tag: "new-detour"}
	provider.overrideDialer = &option.OverrideDialerOptions{Detour: &detour}
	err := provider.fetch(context.Background(), true)
	require.ErrorContains(t, err, "provider dependency not found: prov/B")
	_, found := provider.Outbound("prov/A")
	require.False(t, found)

	cache.saved = &adapter.SavedBinary{Content: []byte(subscription)}
	restored, _ := newCacheTestProvider(cache, server.URL)
	restored.include = provider.include
	restored.overrideDialer = provider.overrideDialer
	loaded, err := restored.loadCacheFile()
	require.False(t, loaded)
	require.ErrorContains(t, err, "provider dependency not found: prov/B")
	_, found = restored.Outbound("prov/A")
	require.False(t, found)
}

func TestProviderRemoteCacheSubscriptionInfo304(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`
	const firstInfo = "upload=1; download=2; total=30; expire=40"
	const secondInfo = "upload=10; download=20; total=30; expire=40"
	tests := []struct {
		name     string
		initial  string
		update   string
		expected adapter.SubscriptionInfo
	}{
		{"initial-only", firstInfo, "", adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 30, Expire: 40}},
		{"both", firstInfo, secondInfo, adapter.SubscriptionInfo{Upload: 10, Download: 20, Total: 30, Expire: 40}},
		{"update-only", "", secondInfo, adapter.SubscriptionInfo{Upload: 10, Download: 20, Total: 30, Expire: 40}},
		{"neither", "", "", adapter.SubscriptionInfo{}},
	}
	for _, usePath := range []bool{false, true} {
		for _, test := range tests {
			name := map[bool]string{false: "database", true: "file"}[usePath] + "/" + test.name
			t.Run(name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("If-None-Match") == "e1" {
						if test.update != "" {
							w.Header().Set("subscription-userinfo", test.update)
						}
						w.WriteHeader(http.StatusNotModified)
						return
					}
					w.Header().Set("ETag", "e1")
					if test.initial != "" {
						w.Header().Set("subscription-userinfo", test.initial)
					}
					_, _ = io.WriteString(w, subscription)
				}))
				defer server.Close()
				cache := &subscriptionCacheStub{}
				before, _ := newCacheTestProvider(cache, server.URL)
				if usePath {
					before.path = filepath.Join(t.TempDir(), "cache.json")
				}
				before.httpClient = server.Client()
				require.NoError(t, before.fetch(context.Background(), true))
				previousContent := append([]byte(nil), cache.saved.Content...)
				if usePath {
					var err error
					previousContent, err = os.ReadFile(before.path)
					require.NoError(t, err)
				}
				require.NoError(t, before.fetch(context.Background(), false))
				require.Equal(t, test.expected, before.SubscriptionInfo())
				content := cache.saved.Content
				if usePath {
					var err error
					content, err = os.ReadFile(before.path)
					require.NoError(t, err)
					require.True(t, cache.saved.Hash.Equal(hash.MakeHash(content)), "database hash must match cache file")
				}
				require.True(t, strings.HasPrefix(string(content), rawCacheHeader+"\n"))
				require.Equal(t, test.initial != "" || test.update != "", strings.HasPrefix(string(content), rawCacheHeader+"\n# "))
				if test.update == "" {
					require.Equal(t, previousContent, content)
				}
				after, _ := newCacheTestProvider(cache, server.URL)
				after.path = before.path
				loaded, err := after.loadCacheFile()
				require.NoError(t, err)
				require.True(t, loaded)
				require.Equal(t, test.expected, after.SubscriptionInfo())
				after.httpClient = server.Client()
				require.NoError(t, after.fetch(context.Background(), false))
				content = cache.saved.Content
				if usePath {
					content, err = os.ReadFile(after.path)
					require.NoError(t, err)
				}
				require.True(t, strings.HasPrefix(string(content), rawCacheHeader+"\n"))
				require.Equal(t, test.initial != "" || test.update != "", strings.HasPrefix(string(content), rawCacheHeader+"\n# "))
			})
		}
	}
}

func TestProviderRemoteFetchJSONWithInfoLikeTag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"outbounds":[{"type":"socks","tag":"n total=1","server":"127.0.0.1","server_port":1080}]}`)
	}))
	defer server.Close()
	cache := &subscriptionCacheStub{}
	provider, _ := newCacheTestProvider(cache, server.URL)
	provider.httpClient = server.Client()
	require.NoError(t, provider.fetch(context.Background(), true))
	restored, _ := newCacheTestProvider(cache, server.URL)
	loaded, err := restored.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	_, found := restored.Outbound("prov/n total=1")
	require.True(t, found)
	require.Equal(t, adapter.SubscriptionInfo{}, restored.SubscriptionInfo())
}

func TestProviderRemoteFetchBodyInfoLine(t *testing.T) {
	const info = "upload=1; download=2; total=3; expire=4"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "# "+info+"\n"+`{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`)
	}))
	defer server.Close()
	cache := &subscriptionCacheStub{}
	provider, _ := newCacheTestProvider(cache, server.URL)
	provider.httpClient = server.Client()
	require.NoError(t, provider.fetch(context.Background(), true))
	require.True(t, strings.HasPrefix(string(cache.saved.Content), rawCacheHeader+"\n# "+info+";\n"))
	restored, _ := newCacheTestProvider(cache, server.URL)
	loaded, err := restored.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}, restored.SubscriptionInfo())
}

func TestProviderRemoteCacheInfoLine(t *testing.T) {
	t.Parallel()
	const compact = `{"outbounds":[{"type":"socks","tag":"n total=1","server":"127.0.0.1","server_port":1080}]}`
	for _, firstLine := range []string{"", "# upload=1; download=2; total=3; expire=4;", "upload=1; download=2; total=3; expire=4"} {
		name := firstLine
		if name == "" {
			name = "compact JSON"
		}
		t.Run(name, func(t *testing.T) {
			content := compact
			if firstLine != "" {
				content = firstLine + "\n" + compact
			}
			cache := &subscriptionCacheStub{saved: &adapter.SavedBinary{Content: []byte(content)}}
			provider, _ := newCacheTestProvider(cache, "https://example.com")
			loaded, err := provider.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			_, found := provider.Outbound("prov/n total=1")
			require.True(t, found)
			if strings.HasPrefix(content, "{") {
				require.Equal(t, adapter.SubscriptionInfo{}, provider.SubscriptionInfo())
			} else {
				require.Equal(t, adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}, provider.SubscriptionInfo())
			}
		})
	}
}

func TestProviderRemoteCacheCRLFHeader(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`
	const url = "https://example.com/sub"
	cachePath := filepath.Join(t.TempDir(), "sub.json")
	raw := encodeCachedContent(true, adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}, []byte(subscription))
	crlf := strings.ReplaceAll(string(raw), "\n", "\r\n")
	require.NoError(t, os.WriteFile(cachePath, []byte(crlf), 0o600))

	provider, _ := newCacheTestProvider(nil, url)
	provider.path = cachePath
	loaded, err := provider.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.False(t, provider.UpdatedAt().IsZero())
	require.Equal(t, adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}, provider.SubscriptionInfo())
	_, found := provider.Outbound("prov/A")
	require.True(t, found)
}

func TestProviderRemoteCacheDecodeFailureDoesNotMutateSubscriptionInfo(t *testing.T) {
	t.Parallel()
	cache := &subscriptionCacheStub{
		saved: &adapter.SavedBinary{
			Content: []byte(rawCacheHeader + "\n# upload=1; download=2; total=3; expire=4;\nnot-valid-subscription"),
		},
	}
	provider, _ := newCacheTestProvider(cache, "https://example.com/sub")
	loaded, err := provider.loadCacheFile()
	require.Error(t, err)
	require.False(t, loaded)
	require.Equal(t, adapter.SubscriptionInfo{}, provider.SubscriptionInfo())
}

func TestProviderRemoteUpdateAfterClose(t *testing.T) {
	t.Parallel()
	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL: "https://example.com/sub",
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.ticker = time.NewTicker(time.Hour)
	require.NoError(t, p.Close())
	require.Nil(t, p.ticker)
	require.ErrorIs(t, p.Update(), context.Canceled)
	require.Nil(t, p.ticker)
}

func TestProviderRemoteSaveCacheFileFailureDoesNotCorruptDB(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, subscription)
	}))
	defer server.Close()

	// Make target path unwritable (directory) to simulate saveCacheFile failure.
	badCache := &subscriptionCacheStub{}
	badProvider, _ := newCacheTestProvider(badCache, server.URL)
	badProvider.path = t.TempDir()
	badProvider.httpClient = server.Client()
	require.NoError(t, badProvider.fetch(context.Background(), true))
	_, found := badProvider.Outbound("prov/A")
	require.True(t, found)
	require.Nil(t, badCache.saved)
	require.Empty(t, badProvider.lastEtag)

	// Once the path becomes writable, the next fetch sends no If-None-Match,
	// persists cache+DB, and subsequent 304 responses sync updated ETags.
	var requests int
	recoverServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			require.Empty(t, r.Header.Get("If-None-Match"))
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, subscription)
			return
		}
		require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
		w.Header().Set("ETag", `"v2"`)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer recoverServer.Close()

	badProvider.url = recoverServer.URL
	badProvider.urlHash = sha256.Sum256([]byte(recoverServer.URL))
	badProvider.path = filepath.Join(t.TempDir(), "recovered.json")
	badProvider.httpClient = recoverServer.Client()
	require.NoError(t, badProvider.fetch(context.Background(), false))
	require.NotNil(t, badCache.saved)
	require.Equal(t, `"v1"`, badCache.saved.LastEtag)

	require.NoError(t, badProvider.fetch(context.Background(), false))
	require.Equal(t, `"v2"`, badProvider.lastEtag)
	require.Equal(t, `"v2"`, badCache.saved.LastEtag)
}

func TestProviderRemoteClashCachePreservesRawText(t *testing.T) {
	t.Parallel()
	const clashSub = `proxies:
  - name: good
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: bad-snell
    type: snell
    server: 127.0.0.1
    port: 1081
    psk: secret
    version: 3
  - name: bad-hy2
    type: hysteria2
    server: 127.0.0.1
    port: 1082
    password: secret
    obfs: unknown-obfs
`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, clashSub)
	}))
	defer server.Close()

	for _, usePath := range []bool{false, true} {
		t.Run(map[bool]string{false: "database", true: "file"}[usePath], func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			first, _ := newCacheTestProvider(cache, server.URL)
			if usePath {
				first.path = filepath.Join(t.TempDir(), "clash.yaml")
			}
			first.exclude = regexp.MustCompile(`^bad-`)
			first.httpClient = server.Client()
			require.NoError(t, first.fetch(context.Background(), true))
			_, found := first.Outbound("prov/good")
			require.True(t, found)
			require.NotNil(t, cache.saved)
			cachedContent := cache.saved.Content
			if usePath {
				var err error
				cachedContent, err = os.ReadFile(first.path)
				require.NoError(t, err)
			}
			require.Equal(t, rawCacheHeader+"\n"+clashSub, string(cachedContent))

			restored, _ := newCacheTestProvider(cache, server.URL)
			restored.path = first.path
			restored.exclude = regexp.MustCompile(`^bad-`)
			loaded, err := restored.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			_, found = restored.Outbound("prov/good")
			require.True(t, found)
		})
	}
}

func TestParseInfoAndFetchInfoLikeFirstLine(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name     string
		input    string
		expected adapter.SubscriptionInfo
	}{
		{"standard", "upload=1; download=2; total=3; expire=4", adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}},
		{"comment_trailing_semicolon", "# upload=1; download=2; total=3; expire=4;", adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}},
		{"empty_expire", "upload=1; download=2; total=3; expire=", adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 0}},
		{"extra_field", "upload=1; download=2; total=3; expire=4; reset_day=15", adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			info, ok := parseInfo(tc.input)
			require.True(t, ok)
			require.Equal(t, tc.expected, info)
		})
	}

	invalidCases := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"comment_only", "#"},
		{"compact_json", `{"outbounds":[{"type":"socks","tag":"n total=1","server":"127.0.0.1","server_port":1080}]}`},
		{"bom_json", "\xef\xbb\xbf" + `{"outbounds":[{"type":"socks","tag":"n total=1","server":"127.0.0.1","server_port":1080}]}`},
		{"raw_link_fragment", "trojan://pass@127.0.0.1:443?sni=a.example.com#HK total=100"},
		{"raw_link_query", "trojan://pass@127.0.0.1:443?sni=a.example.com&expire=123#node"},
		{"inline_yaml", `proxies: [{name: "total=1", type: socks5}]`},
		{"freeform_comment", "# total=1 nodes available"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			info, ok := parseInfo(tc.input)
			require.False(t, ok)
			require.Equal(t, adapter.SubscriptionInfo{}, info)
		})
	}

	// Ensure a raw link subscription whose first line contains total=100 is not dropped.
	const rawLink = "trojan://pass@127.0.0.1:443?sni=a.example.com#HK%20total=100"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, rawLink)
	}))
	defer server.Close()
	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL: server.URL,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	defer func() { require.NoError(t, p.Close()) }()
	p.httpClient = server.Client()
	require.NoError(t, p.fetch(ctx, true))
	_, found := p.Outbound("sub/HK total=100")
	require.True(t, found)
	require.Equal(t, adapter.SubscriptionInfo{}, p.SubscriptionInfo())
}

func TestProviderRemote304MissingCacheResetsETag(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"e1"` {
			w.Header().Set("subscription-userinfo", "upload=10; download=20; total=30; expire=40")
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"e1"`)
		_, _ = io.WriteString(w, subscription)
	}))
	defer server.Close()

	// File cache removed externally before a 304 with new userinfo resets ETag so next fetch rebuilds cache.
	cache := &subscriptionCacheStub{}
	p, _ := newCacheTestProvider(cache, server.URL)
	p.path = filepath.Join(t.TempDir(), "cache.json")
	p.httpClient = server.Client()
	require.NoError(t, p.fetch(context.Background(), true))
	require.NoError(t, os.Remove(p.path))

	require.NoError(t, p.fetch(context.Background(), false))
	require.Empty(t, p.lastEtag)

	require.NoError(t, p.fetch(context.Background(), false))
	require.Equal(t, `"e1"`, p.lastEtag)
	_, err := os.Stat(p.path)
	require.NoError(t, err)

	// Database record removed externally before a 304 also resets ETag.
	dbCache := &subscriptionCacheStub{}
	pDB, _ := newCacheTestProvider(dbCache, server.URL)
	pDB.httpClient = server.Client()
	require.NoError(t, pDB.fetch(context.Background(), true))
	dbCache.saved = nil
	require.NoError(t, pDB.fetch(context.Background(), false))
	require.Empty(t, pDB.lastEtag)
}

type updatingRejectedLogger struct {
	log.ContextLogger
	rejected chan struct{}
}

func (l *updatingRejectedLogger) Error(args ...any) {
	if strings.Contains(fmt.Sprint(args...), "provider is updating") {
		select {
		case l.rejected <- struct{}{}:
		default:
		}
	}
}

func TestProviderRemoteLoopUpdateTickerSurvivesConcurrentUpdate(t *testing.T) {
	t.Parallel()
	const subscription = `{"outbounds":[{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1080}]}`
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, subscription)
	}))
	defer server.Close()

	p, _ := newCacheTestProvider(nil, server.URL)
	ctx, cancel := context.WithCancel(p.ctx)
	p.ctx = ctx
	p.cancel = cancel
	p.httpClient = server.Client()
	p.updateInterval = 20 * time.Millisecond
	p.ticker = time.NewTicker(p.updateInterval)
	rejected := make(chan struct{}, 1)
	p.logger = &updatingRejectedLogger{ContextLogger: p.logger, rejected: rejected}
	defer func() { require.NoError(t, p.Close()) }()

	// Simulate an in-flight external Update blocking the initial immediate refresh.
	p.updating.Store(true)
	p.workers.Add(1)
	go func() {
		defer p.workers.Done()
		p.loopUpdate(true)
	}()

	select {
	case <-rejected:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for immediate updateOnce to hit updating guard")
	}
	p.updating.Store(false)

	require.Eventually(t, func() bool {
		return requests.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond, "ticker must remain active after immediate updateOnce collision")
}
