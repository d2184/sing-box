package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/hash"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func RegisterProvider(registry *provider.Registry) {
	provider.Register[option.ProviderRemoteOptions](registry, C.ProviderTypeRemote, NewProviderRemote)
}

var _ adapter.Provider = (*ProviderRemote)(nil)

const (
	defaultProviderFetchTimeout = time.Minute
	maxProviderResponseBytes    = 32 << 20
)

type ProviderRemote struct {
	provider.Adapter
	ctx                   context.Context
	fetchAccess           sync.Mutex
	workers               sync.WaitGroup
	cancel                context.CancelFunc
	logger                log.ContextLogger
	outbound              adapter.OutboundManager
	provider              adapter.ProviderManager
	cacheFile             adapter.CacheFile
	httpClient            *http.Client
	fetchTimeout          time.Duration
	maxResponseBytes      int64
	hash                  hash.HashType
	infoMu                sync.RWMutex
	lastEtag              string
	hasCachedContent      bool
	pendingGeneration     uint64
	pendingPromotion      *pendingCachePromotion
	discardPendingOnClose atomic.Bool
	started               bool
	updateLoopStarted     bool
	lastUpdated           time.Time
	subscriptionInfo      adapter.SubscriptionInfo
	ticker                *time.Ticker
	updating              atomic.Bool

	httpClientOptions *option.HTTPClientOptions
	downloadDetour    string
	url               string
	urlHash           [32]byte
	path              string
	userAgent         string
	updateInterval    time.Duration
	exclude           *regexp.Regexp
	include           *regexp.Regexp

	overrideDialer   *option.OverrideDialerOptions
	overrideEndpoint *option.OverrideEndpointOptions
}

type pendingCachePromotion struct {
	generation uint64
	hasInfo    bool
	info       adapter.SubscriptionInfo
	rawContent string
	etag       string
	updatedAt  time.Time
}

func NewProviderRemote(ctx context.Context, router adapter.Router, logFactory log.Factory, tag string, options option.ProviderRemoteOptions) (adapter.Provider, error) {
	if options.URL == "" {
		return nil, E.New("provider URL is required")
	}
	var path string
	if options.Path != "" {
		path = filemanager.BasePath(ctx, options.Path)
		path, _ = filepath.Abs(path)
		info, err := filemanager.Stat(ctx, path)
		if err == nil && info.IsDir() {
			return nil, E.New("provider path is a directory: ", path)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, E.Cause(err, "check provider path")
		}
	}
	updateInterval := time.Duration(options.UpdateInterval)
	if updateInterval <= 0 {
		updateInterval = 24 * time.Hour
	}
	if updateInterval < time.Hour {
		updateInterval = time.Hour
	}
	//nolint:staticcheck
	userAgent := options.UserAgent
	if userAgent != "" {
		deprecated.Report(ctx, deprecated.OptionLegacyProviderUserAgent)
	}
	if userAgent != "" && options.HTTPClient != nil && !options.HTTPClient.IsEmpty() {
		return nil, E.New("user_agent conflicts with http_client: configure User-Agent via http_client.headers instead")
	}
	if userAgent == "" {
		userAgent = "sing-box " + C.Version
	}
	ctx, cancel := context.WithCancel(ctx)
	outbound := service.FromContext[adapter.OutboundManager](ctx)
	logger := logFactory.NewLogger(F.ToString("provider/remote", "[", tag, "]"))
	url := options.URL
	p := &ProviderRemote{
		Adapter:  provider.NewAdapter(ctx, router, outbound, logFactory, logger, tag, C.ProviderTypeRemote, options.HealthCheck),
		ctx:      ctx,
		cancel:   cancel,
		logger:   logger,
		outbound: outbound,
		provider: service.FromContext[adapter.ProviderManager](ctx),

		httpClientOptions: options.HTTPClient,
		fetchTimeout:      defaultProviderFetchTimeout,
		maxResponseBytes:  maxProviderResponseBytes,
		url:               url,
		urlHash:           sha256.Sum256([]byte(url)),
		path:              path,
		userAgent:         userAgent,
		updateInterval:    updateInterval,
		exclude:           (*regexp.Regexp)(options.Exclude),
		include:           (*regexp.Regexp)(options.Include),

		overrideDialer:   options.OverrideDialer,
		overrideEndpoint: options.OverrideEndpoint,
	}
	//nolint:staticcheck
	if err := adapter.BindOutboundReference(ctx, options.DownloadDetour, &p.downloadDetour); err != nil {
		cancel()
		return nil, err
	}
	if options.HTTPClient != nil {
		if err := adapter.BindOutboundReference(ctx, options.HTTPClient.Detour, nil); err != nil {
			cancel()
			return nil, err
		}
	}
	if options.OverrideDialer != nil && options.OverrideDialer.Detour != nil {
		if err := adapter.BindOutboundReference(ctx, *options.OverrideDialer.Detour, nil); err != nil {
			cancel()
			return nil, err
		}
	}
	return p, nil
}

func (s *ProviderRemote) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	s.cacheFile = service.FromContext[adapter.CacheFile](s.ctx)
	loadedFromCache, err := s.loadCacheFile()
	if err != nil {
		s.logger.Warn(E.Cause(err, "restore cached outbound provider, will refetch"))
	}
	transport, err := s.resolveTransport()
	if err != nil {
		return E.Cause(err, "create provider http client")
	}
	startContext.Register(transport)
	s.httpClient = newProviderHTTPClient(transport)
	if !loadedFromCache {
		ctx = interrupt.ContextWithIsProviderConnection(ctx)
		err = s.fetch(ctx, true)
		if err != nil {
			return E.Cause(err, "initial outbound provider: ", s.Tag())
		}
	}
	if err := s.Adapter.Start(); err != nil {
		return err
	}
	s.fetchAccess.Lock()
	s.started = true
	s.fetchAccess.Unlock()
	return nil
}

func (s *ProviderRemote) Update() error {
	ctx := interrupt.ContextWithIsProviderConnection(s.ctx)
	return s.fetch(ctx, false)
}

func (s *ProviderRemote) UpdatedAt() time.Time {
	s.infoMu.RLock()
	defer s.infoMu.RUnlock()
	return s.lastUpdated
}

func (s *ProviderRemote) SubscriptionInfo() adapter.SubscriptionInfo {
	s.infoMu.RLock()
	defer s.infoMu.RUnlock()
	return s.subscriptionInfo
}

func (s *ProviderRemote) Close() error {
	s.cancel()
	// Serialize with any in-flight OnStarted() so its workers.Add(1) completes
	// before Wait(), without holding fetchAccess while waiting on loopUpdate.
	s.fetchAccess.Lock()
	s.fetchAccess.Unlock()
	s.workers.Wait()
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if s.pendingPromotion != nil {
		if s.discardPendingOnClose.Load() && s.pendingGeneration == s.pendingPromotion.generation {
			s.clearPendingCache()
		}
		s.pendingPromotion = nil
	}
	if s.ticker != nil {
		s.ticker.Stop()
		s.ticker = nil
	}
	return common.Close(&s.Adapter)
}

func (s *ProviderRemote) OnPostStart() {
	s.discardPendingOnClose.Store(true)
}

func (s *ProviderRemote) MarkStartFailed() {
	s.discardPendingOnClose.Store(true)
}

func (s *ProviderRemote) OnStarted() {
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	promo := s.pendingPromotion
	if promo != nil {
		s.pendingPromotion = nil
		if err := s.saveCache(promo.updatedAt, promo.etag, promo.hasInfo, promo.info, []byte(promo.rawContent)); err != nil {
			s.lastEtag = ""
			s.logger.Warn(E.Cause(err, "promote pending outbound provider cache"))
		} else if s.pendingGeneration == promo.generation {
			s.clearPendingCache()
		}
	}
	if s.started && !s.updateLoopStarted {
		s.updateLoopStarted = true
		remaining := time.Until(s.UpdatedAt().Add(s.updateInterval))
		initialInterval := s.updateInterval
		if remaining > 0 && remaining < initialInterval {
			initialInterval = remaining
		}
		s.ticker = time.NewTicker(initialInterval)
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.loopUpdate(remaining <= 0)
		}()
	}
}

func (s *ProviderRemote) resolveTransport() (adapter.HTTPTransport, error) {
	httpClientManager := service.FromContext[adapter.HTTPClientManager](s.ctx)
	if s.httpClientOptions != nil && !s.httpClientOptions.IsEmpty() {
		if s.downloadDetour != "" {
			return nil, E.New("http_client conflicts with deprecated download_detour field")
		}
		return httpClientManager.ResolveTransport(s.ctx, s.logger, *s.httpClientOptions)
	}
	if s.downloadDetour != "" {
		deprecated.Report(s.ctx, deprecated.OptionLegacyProviderDownloadDetour)
		return httpClientManager.ResolveTransport(s.ctx, s.logger, option.HTTPClientOptions{
			DialerOptions: option.DialerOptions{
				Detour: option.OutboundReference{Tag: s.downloadDetour},
			},
			DisableEmptyDirectCheck: true,
		})
	}
	defaultTransport := httpClientManager.DefaultTransport()
	if defaultTransport == nil {
		return nil, E.New("default http client transport is not initialized")
	}
	return defaultTransport, nil
}

func (s *ProviderRemote) updateOnce() {
	ctx := interrupt.ContextWithIsProviderConnection(s.ctx)
	if err := s.fetch(ctx, false); err != nil {
		s.logger.Error("update outbound provider: ", err)
	}
}

func (s *ProviderRemote) fetch(ctx context.Context, isStart bool) error {
	if s.updating.Swap(true) {
		return E.New("provider is updating")
	}
	defer s.updating.Store(false)
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !isStart && s.ticker != nil {
		defer func() {
			if s.ctx.Err() == nil && s.ticker != nil {
				s.ticker.Reset(s.updateInterval)
			}
		}()
	}
	s.logger.Debug("updating outbound provider ", s.Tag(), " from ", redactURL(s.url))
	req, err := http.NewRequest(http.MethodGet, s.url, nil)
	if err != nil {
		return redactURLError(err)
	}
	if s.lastEtag != "" {
		req.Header.Set("If-None-Match", s.lastEtag)
	}
	req.Header.Set("User-Agent", s.userAgent)
	if !isStart {
		defer s.httpClient.CloseIdleConnections()
	}
	fetchTimeout := s.fetchTimeout
	if fetchTimeout <= 0 {
		fetchTimeout = defaultProviderFetchTimeout
	}
	fetchCtx, cancelFetch := context.WithTimeout(ctx, fetchTimeout)
	defer cancelFetch()
	if ctx != s.ctx {
		stop := context.AfterFunc(s.ctx, cancelFetch)
		defer stop()
	}
	fetchCtx = context.WithValue(fetchCtx, providerRedirectStateKey{}, &providerRedirectState{
		initialOrigin: req.URL,
	})
	resp, err := s.httpClient.Do(req.WithContext(fetchCtx))
	if err != nil {
		return redactURLError(err)
	}
	defer resp.Body.Close()
	infoStr := resp.Header.Get("subscription-userinfo")
	info, hasInfo := parseInfo(infoStr)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if !s.hasCachedContent {
			return E.New("unexpected status: ", resp.Status)
		}
		if etag := resp.Header.Get("Etag"); etag != "" {
			s.lastEtag = etag
		}
		now := time.Now()
		s.infoMu.Lock()
		if hasInfo {
			s.subscriptionInfo = info
		}
		s.lastUpdated = now
		s.infoMu.Unlock()
		if s.pendingPromotion != nil {
			if hasInfo {
				s.pendingPromotion.hasInfo = true
				s.pendingPromotion.info = info
			}
			s.pendingPromotion.etag = s.lastEtag
			s.pendingPromotion.updatedAt = now
		} else {
			if err := s.touchCache(now, hasInfo, info); err != nil {
				s.lastEtag = ""
				s.logger.Error("save outbound provider cache file: ", err)
			}
			s.clearPendingCache()
		}
		s.logger.Info("update outbound provider ", s.Tag(), ": not modified")
		return nil
	default:
		return E.New("unexpected status: ", resp.Status)
	}
	maxBytes := s.maxResponseBytes
	if maxBytes <= 0 {
		maxBytes = maxProviderResponseBytes
	}
	if resp.ContentLength > maxBytes {
		return E.New("provider response too large: ", resp.ContentLength, " bytes")
	}
	contentRaw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return redactURLError(err)
	}
	if int64(len(contentRaw)) > maxBytes {
		return E.New("provider response exceeds limit of ", maxBytes, " bytes")
	}
	content, _ := parser.DecodeBase64URLSafe(string(contentRaw))
	if !hasInfo {
		firstLine, others := getFirstLine(content)
		if info, hasInfo = parseInfo(firstLine); hasInfo {
			content, _ = parser.DecodeBase64URLSafe(others)
		}
	}
	if err := s.updateProviderFromContent(content); err != nil {
		if errors.Is(err, provider.ErrRestartRequired) {
			if cacheErr := s.savePendingCache(hasInfo, info, []byte(content), resp.Header.Get("Etag"), time.Now()); cacheErr != nil {
				return E.Errors(err, E.Cause(cacheErr, "save pending outbound provider cache"))
			}
		}
		return err
	}
	now := time.Now()
	etag := resp.Header.Get("Etag")
	s.infoMu.Lock()
	s.subscriptionInfo = info
	s.lastUpdated = now
	s.infoMu.Unlock()
	if s.pendingPromotion != nil {
		if err := s.savePendingCache(hasInfo, info, []byte(content), etag, now); err != nil {
			s.lastEtag = ""
			s.logger.Error("save pending outbound provider cache: ", err)
			etag = ""
		} else {
			s.lastEtag = etag
		}
		s.pendingPromotion = &pendingCachePromotion{
			generation: s.pendingGeneration,
			hasInfo:    hasInfo,
			info:       info,
			rawContent: content,
			etag:       etag,
			updatedAt:  now,
		}
		s.logger.Info("updated pending outbound provider ", s.Tag())
		return nil
	}
	if err := s.saveCache(now, etag, hasInfo, info, []byte(content)); err != nil {
		s.lastEtag = ""
		s.logger.Error("save outbound provider cache file: ", err)
	} else {
		s.lastEtag = etag
	}
	s.clearPendingCache()
	s.logger.Info("updated outbound provider ", s.Tag())
	return nil
}

func (s *ProviderRemote) loadCacheFile() (bool, error) {
	if s.loadPendingCacheFile() {
		return true, nil
	}
	var content []byte
	var lastUpdated time.Time
	var lastEtag string
	var saveSub *adapter.SavedBinary
	if s.cacheFile != nil {
		if saveSub = s.cacheFile.LoadSubscription(s.Tag()); saveSub != nil {
			if len(saveSub.URLHash) > 0 && !bytes.Equal(saveSub.URLHash, s.urlHash[:]) {
				s.logger.Info("cached outbound provider was downloaded from another URL, will refetch")
				return false, nil
			}
			s.hash = saveSub.Hash
		}
	}
	if s.path != "" {
		info, err := filemanager.Stat(s.ctx, s.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		case err != nil:
			return false, err
		case info.IsDir():
			return false, E.New("provider path is a directory: ", s.path)
		}
		content, err = filemanager.ReadFile(s.ctx, s.path)
		if err != nil {
			return false, err
		}
		if saveSub != nil {
			if !s.hash.Equal(hash.MakeHash(content)) {
				return false, E.New("load outbound provider cache file failed: validation failed")
			}
			lastUpdated = saveSub.LastUpdated
			lastEtag = saveSub.LastEtag
		} else {
			lastUpdated = info.ModTime()
		}
	} else if saveSub != nil && len(saveSub.Content) > 0 {
		content = saveSub.Content
		lastUpdated = saveSub.LastUpdated
		lastEtag = saveSub.LastEtag
	} else {
		return false, nil
	}
	decodedContent, info, hasInfo, isRaw := decodeContent(content)
	if err := s.updateProviderFromContent(decodedContent); err != nil {
		return false, err
	}
	s.infoMu.Lock()
	if hasInfo {
		s.subscriptionInfo = info
	}
	if isRaw {
		s.lastUpdated = lastUpdated
	} else {
		// Legacy processed cache lacks raw subscription bytes; force an
		// unconditional refresh so updated overrides/filters replace it.
		s.lastUpdated = time.Time{}
	}
	s.infoMu.Unlock()
	if isRaw {
		s.lastEtag = lastEtag
	} else {
		s.lastEtag = ""
	}
	return true, nil
}

type providerRedirectStateKey struct{}

type providerRedirectState struct {
	initialOrigin *url.URL
	crossOrigin   atomic.Bool
}

type providerRedirectTransport struct {
	base http.RoundTripper
}

func (t *providerRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if state, ok := req.Context().Value(providerRedirectStateKey{}).(*providerRedirectState); ok && state != nil {
		if state.crossOrigin.Load() || !sameOrigin(state.initialOrigin, req.URL) {
			state.crossOrigin.Store(true)
			req = req.Clone(httpclient.ContextWithSkipManagedHeaders(req.Context()))
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Referer")
			req.Host = ""
		}
	}
	return t.base.RoundTrip(req)
}

func (t *providerRedirectTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func newProviderHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: &providerRedirectTransport{base: transport},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			// Never send Referer across redirects so subscription path/query tokens are not leaked.
			req.Header.Del("Referer")
			if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
				if state, ok := req.Context().Value(providerRedirectStateKey{}).(*providerRedirectState); ok && state != nil {
					state.crossOrigin.Store(true)
				}
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
				req.Host = ""
			}
			return nil
		},
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectiveURLPort(a) == effectiveURLPort(b)
}

func effectiveURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

const (
	rawCacheHeader           = "# sing-box-provider-raw: v1"
	pendingCacheHeaderPrefix = "# sing-box-provider-pending: v1 "
)

func splitRawCache(content string) (string, adapter.SubscriptionInfo, bool, bool) {
	firstLine, rest := getFirstLine(content)
	if firstLine != rawCacheHeader {
		return "", adapter.SubscriptionInfo{}, false, false
	}
	nextLine, afterNext := getFirstLine(rest)
	if info, ok := parseInfo(nextLine); ok {
		return afterNext, info, true, true
	}
	return rest, adapter.SubscriptionInfo{}, false, true
}

func decodeContent(contentRaw []byte) (string, adapter.SubscriptionInfo, bool, bool) {
	if body, info, hasInfo, isRaw := splitRawCache(string(contentRaw)); isRaw {
		return body, info, hasInfo, true
	}
	content, _ := parser.DecodeBase64URLSafe(string(contentRaw))
	firstLine, others := getFirstLine(content)
	if info, ok := parseInfo(firstLine); ok {
		content, _ = parser.DecodeBase64URLSafe(others)
		return content, info, true, false
	}
	return content, adapter.SubscriptionInfo{}, false, false
}

func (s *ProviderRemote) loopUpdate(immediate bool) {
	if immediate {
		s.updateOnce()
		runtime.GC()
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.ticker.C:
			s.updateOnce()
			runtime.GC()
		}
	}
}

func (s *ProviderRemote) saveCache(now time.Time, etag string, hasInfo bool, info adapter.SubscriptionInfo, rawContent []byte) error {
	if s.path == "" && s.cacheFile == nil {
		return nil
	}
	cacheContent := encodeCachedContent(hasInfo, info, rawContent)
	if s.path != "" {
		if err := s.saveCacheFile(cacheContent); err != nil {
			return err
		}
	}
	if s.cacheFile == nil {
		return nil
	}
	saveSub := &adapter.SavedBinary{
		LastUpdated: now,
		LastEtag:    etag,
		URLHash:     s.urlHash[:],
	}
	if s.path != "" {
		saveSub.Hash = s.hash
	} else {
		saveSub.Content = cacheContent
	}
	return s.cacheFile.SaveSubscription(s.Tag(), saveSub)
}

func (s *ProviderRemote) touchCache(now time.Time, hasInfo bool, info adapter.SubscriptionInfo) error {
	if s.path != "" && hasInfo {
		existing, err := filemanager.ReadFile(s.ctx, s.path)
		if err != nil {
			return err
		}
		if s.cacheFile != nil && !s.hash.Equal(hash.MakeHash(existing)) {
			return E.New("validation failed")
		}
		body, _, _, isRaw := splitRawCache(string(existing))
		if !isRaw || body == "" {
			return E.New("invalid cached provider header")
		}
		if err := s.saveCacheFile(encodeCachedContent(true, info, []byte(body))); err != nil {
			return err
		}
	}
	if s.cacheFile == nil {
		return nil
	}
	saveSub := s.cacheFile.LoadSubscription(s.Tag())
	if saveSub == nil {
		return E.New("missing cached subscription metadata")
	}
	saveSub.LastUpdated = now
	saveSub.LastEtag = s.lastEtag
	saveSub.URLHash = s.urlHash[:]
	if s.path != "" {
		saveSub.Hash = s.hash
	} else if hasInfo {
		body, _, _, isRaw := splitRawCache(string(saveSub.Content))
		if !isRaw || body == "" {
			return E.New("invalid cached provider header")
		}
		saveSub.Content = encodeCachedContent(true, info, []byte(body))
	}
	return s.cacheFile.SaveSubscription(s.Tag(), saveSub)
}

func encodeCachedContent(hasInfo bool, info adapter.SubscriptionInfo, contentRaw []byte) []byte {
	var prefix strings.Builder
	prefix.WriteString(rawCacheHeader)
	prefix.WriteByte('\n')
	if hasInfo {
		fmt.Fprintf(
			&prefix,
			"# upload=%d; download=%d; total=%d; expire=%d;\n",
			info.Upload,
			info.Download,
			info.Total,
			info.Expire,
		)
	}
	return append([]byte(prefix.String()), contentRaw...)
}

func (s *ProviderRemote) pendingCacheTagPrefix() string {
	tagHash := sha256.Sum256([]byte(s.Tag()))
	return pendingCacheHeaderPrefix + hex.EncodeToString(tagHash[:]) + " "
}

func (s *ProviderRemote) pendingCacheHeader() string {
	return s.pendingCacheTagPrefix() + hex.EncodeToString(s.urlHash[:])
}

func encodePendingCacheFile(headerLine string, encodedRaw []byte) []byte {
	var buffer bytes.Buffer
	buffer.Grow(len(headerLine) + 1 + len(encodedRaw))
	buffer.WriteString(headerLine)
	buffer.WriteByte('\n')
	buffer.Write(encodedRaw)
	return buffer.Bytes()
}

func (s *ProviderRemote) classifyPendingFile(pendingPath string) (exists bool, ownedByTag bool, ownedByURL bool, err error) {
	file, err := filemanager.Open(s.ctx, pendingPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, false, false, nil
		}
		return false, false, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, false, false, err
	}
	if info.IsDir() {
		return false, false, false, E.New("provider path is a directory: ", pendingPath)
	}
	header := s.pendingCacheHeader()
	probe := make([]byte, len(header)+2)
	n, readErr := io.ReadFull(file, probe)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return true, false, false, readErr
	}
	firstLine, _ := getFirstLine(string(probe[:n]))
	if firstLine == header {
		return true, true, true, nil
	}
	if strings.HasPrefix(firstLine, s.pendingCacheTagPrefix()) {
		return true, true, false, nil
	}
	return true, false, false, nil
}

func (s *ProviderRemote) pendingCachePath() string {
	if s.path == "" {
		return ""
	}
	return s.path + ".pending"
}

func (s *ProviderRemote) pendingCacheTag() string {
	return "\x00pending:" + s.Tag()
}

func hasPendingSubscription(sub *adapter.SavedBinary) bool {
	return sub != nil && (len(sub.Content) > 0 || !sub.Hash.Equal(hash.HashType{}))
}

func (s *ProviderRemote) savePendingCache(hasInfo bool, info adapter.SubscriptionInfo, rawBytes []byte, etag string, updatedAt time.Time) error {
	if s.path == "" && s.cacheFile == nil {
		return nil
	}
	encoded := encodeCachedContent(hasInfo, info, rawBytes)
	var contentHash hash.HashType
	pendingPath := s.pendingCachePath()
	if pendingPath != "" {
		exists, ownedByTag, _, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			return err
		}
		if exists && !ownedByTag {
			return E.New("refusing to overwrite unrelated pending file: ", pendingPath)
		}
		pendingFileBytes := encodePendingCacheFile(s.pendingCacheHeader(), encoded)
		if err := filemanager.MkdirAll(s.ctx, filepath.Dir(pendingPath), 0o755); err != nil {
			return err
		}
		if err := filemanager.WriteFileAtomic(s.ctx, pendingPath, pendingFileBytes, 0o600); err != nil {
			return err
		}
		contentHash = hash.MakeHash(pendingFileBytes)
	}
	if s.cacheFile != nil {
		pendingSub := &adapter.SavedBinary{
			LastUpdated: updatedAt,
			LastEtag:    etag,
			URLHash:     s.urlHash[:],
		}
		if pendingPath != "" {
			pendingSub.Hash = contentHash
		} else {
			pendingSub.Content = encoded
		}
		if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), pendingSub); err != nil {
			if pendingPath != "" {
				_ = filemanager.Remove(s.ctx, pendingPath)
			}
			return err
		}
	}
	s.pendingGeneration++
	return nil
}

func (s *ProviderRemote) clearPendingCache() {
	if pendingPath := s.pendingCachePath(); pendingPath != "" {
		exists, ownedByTag, _, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "inspect pending outbound provider cache file"))
		} else if exists && ownedByTag {
			if err := filemanager.Remove(s.ctx, pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				s.logger.Warn(E.Cause(err, "remove pending outbound provider cache file"))
			}
		}
	}
	if s.cacheFile != nil && hasPendingSubscription(s.cacheFile.LoadSubscription(s.pendingCacheTag())) {
		if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), &adapter.SavedBinary{}); err != nil {
			s.logger.Warn(E.Cause(err, "clear pending outbound provider cache"))
		}
	}
}

func (s *ProviderRemote) loadPendingCacheFile() bool {
	pendingPath := s.pendingCachePath()
	var pendingSub *adapter.SavedBinary
	if s.cacheFile != nil {
		pendingSub = s.cacheFile.LoadSubscription(s.pendingCacheTag())
	}
	var content []byte
	var lastUpdated time.Time
	var lastEtag string
	if pendingPath != "" {
		exists, ownedByTag, ownedByURL, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "inspect pending outbound provider cache file"))
			return false
		}
		if !exists {
			if hasPendingSubscription(pendingSub) {
				s.clearPendingCache()
			}
			return false
		}
		if !ownedByTag {
			// Foreign file at <path>.pending; never read or delete it.
			if hasPendingSubscription(pendingSub) {
				if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), &adapter.SavedBinary{}); err != nil {
					s.logger.Warn(E.Cause(err, "clear orphaned pending outbound provider cache"))
				}
			}
			return false
		}
		if !ownedByURL {
			s.clearPendingCache()
			return false
		}
		if s.cacheFile != nil {
			if !hasPendingSubscription(pendingSub) {
				s.clearPendingCache()
				return false
			}
			if len(pendingSub.URLHash) > 0 && !bytes.Equal(pendingSub.URLHash, s.urlHash[:]) {
				s.clearPendingCache()
				return false
			}
		}
		file, err := filemanager.Open(s.ctx, pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "open pending outbound provider cache file"))
			s.clearPendingCache()
			return false
		}
		rawFileBytes, err := io.ReadAll(file)
		var fileInfo fs.FileInfo
		if err == nil {
			fileInfo, err = file.Stat()
		}
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			s.logger.Warn(E.Cause(E.Errors(err, closeErr), "read pending outbound provider cache file"))
			s.clearPendingCache()
			return false
		}
		if s.cacheFile != nil {
			if !pendingSub.Hash.Equal(hash.MakeHash(rawFileBytes)) {
				s.logger.Warn("pending outbound provider cache file validation failed, falling back to last good cache")
				s.clearPendingCache()
				return false
			}
			lastUpdated = pendingSub.LastUpdated
			lastEtag = pendingSub.LastEtag
		} else {
			lastUpdated = fileInfo.ModTime()
		}
		firstLine, payload := getFirstLine(string(rawFileBytes))
		if firstLine != s.pendingCacheHeader() {
			s.clearPendingCache()
			return false
		}
		content = []byte(payload)
	} else if hasPendingSubscription(pendingSub) && len(pendingSub.Content) > 0 {
		if len(pendingSub.URLHash) > 0 && !bytes.Equal(pendingSub.URLHash, s.urlHash[:]) {
			s.clearPendingCache()
			return false
		}
		content = pendingSub.Content
		lastUpdated = pendingSub.LastUpdated
		lastEtag = pendingSub.LastEtag
	} else {
		return false
	}
	decodedContent, info, hasInfo, isRaw := decodeContent(content)
	if err := s.updateProviderFromContent(decodedContent); err != nil {
		_ = s.Adapter.UpdateNodes(nil, nil)
		s.clearPendingCache()
		s.logger.Warn(E.Cause(err, "apply pending cached outbound provider, falling back to last good cache"))
		return false
	}
	var updatedAt time.Time
	if isRaw {
		updatedAt = lastUpdated
		s.lastEtag = lastEtag
	} else {
		s.lastEtag = ""
	}
	s.infoMu.Lock()
	s.subscriptionInfo = info
	s.lastUpdated = updatedAt
	s.infoMu.Unlock()
	s.pendingGeneration++
	s.pendingPromotion = &pendingCachePromotion{
		generation: s.pendingGeneration,
		hasInfo:    hasInfo,
		info:       info,
		rawContent: decodedContent,
		etag:       s.lastEtag,
		updatedAt:  updatedAt,
	}
	return true
}

func (s *ProviderRemote) saveCacheFile(content []byte) error {
	if err := filemanager.MkdirAll(s.ctx, filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := filemanager.WriteFileAtomic(s.ctx, s.path, content, 0o600); err != nil {
		return err
	}
	s.hash = hash.MakeHash(content)
	return nil
}

var rawURLPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"<>]+`)

type redactedError struct {
	message string
	orig    error
}

func (e *redactedError) Error() string {
	return e.message
}

func (e *redactedError) Is(target error) bool {
	return errors.Is(e.orig, target)
}

func redactErrorString(message string) string {
	if strings.Contains(message, "failed to parse Location header") {
		return "failed to parse redirect Location header"
	}
	if strings.Contains(message, "malformed MIME header") {
		return "malformed HTTP response header"
	}
	return rawURLPattern.ReplaceAllStringFunc(message, redactURL)
}

func redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "<redacted>"
	}
	redacted := parsed.Scheme + "://" + parsed.Host
	if parsed.Path != "" && parsed.Path != "/" {
		redacted += "/<redacted>"
	}
	return redacted
}

func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	if urlErr, ok := err.(*url.Error); ok {
		return &url.Error{
			Op:  urlErr.Op,
			URL: redactURL(urlErr.URL),
			Err: redactURLError(urlErr.Err),
		}
	}
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		redactedInner := &url.Error{
			Op:  urlErr.Op,
			URL: redactURL(urlErr.URL),
			Err: redactURLError(urlErr.Err),
		}
		return &redactedError{
			message: redactedInner.Error(),
			orig:    err,
		}
	}
	msg := err.Error()
	sanitized := redactErrorString(msg)
	if sanitized == msg {
		return err
	}
	return &redactedError{
		message: sanitized,
		orig:    err,
	}
}

func (s *ProviderRemote) updateProviderFromContent(content string) error {
	outboundOpts, endpointOpts, err := parser.ParseSubscription(parser.WithRejectSubscriptionCertPaths(s.ctx), content, s.overrideDialer, s.overrideEndpoint, s.Tag())
	if err != nil {
		return err
	}
	outboundOpts, endpointOpts = s.filterProviderNodes(outboundOpts, endpointOpts)
	updateErr := s.UpdateNodes(outboundOpts, endpointOpts)
	s.UpdateGroups()
	if updateErr != nil {
		return updateErr
	}
	s.hasCachedContent = true
	return nil
}

func (s *ProviderRemote) filterProviderNodes(outboundOpts []option.Outbound, endpointOpts []option.Endpoint) ([]option.Outbound, []option.Endpoint) {
	if s.exclude == nil && s.include == nil {
		return outboundOpts, endpointOpts
	}
	matchesFilter := func(tag string) bool {
		return (s.exclude == nil || !s.exclude.MatchString(tag)) && (s.include == nil || s.include.MatchString(tag))
	}
	fullTag := func(rawTag string) string {
		if rawTag == "" {
			return ""
		}
		if s.Tag() != "" {
			return s.Tag() + "/" + rawTag
		}
		return rawTag
	}

	shadowTLSByFullTag := make(map[string]int)
	for i, it := range outboundOpts {
		if it.Type != C.TypeShadowTLS {
			continue
		}
		if key := fullTag(it.Tag); key != "" {
			if _, exists := shadowTLSByFullTag[key]; !exists {
				shadowTLSByFullTag[key] = i
			}
		}
	}

	keepOutbound := make([]bool, len(outboundOpts))
	var queue []string
	enqueueDialer := func(options any) {
		if wrapper, ok := options.(option.DialerOptionsWrapper); ok {
			if detourTag := wrapper.TakeDialerOptions().Detour.Tag; detourTag != "" {
				queue = append(queue, detourTag)
			}
		}
		switch epOptions := options.(type) {
		case *option.TailscaleEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.DERPDialer, epOptions.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						queue = append(queue, nested.Detour.Tag)
					}
				}
			}
		case *option.NetBirdEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.RelayDialer, epOptions.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						queue = append(queue, nested.Detour.Tag)
					}
				}
			}
		}
	}

	for i, it := range outboundOpts {
		if it.Type == C.TypeShadowTLS {
			continue
		}
		if matchesFilter(it.Tag) {
			keepOutbound[i] = true
			enqueueDialer(it.Options)
		}
	}

	filteredEndpoints := make([]option.Endpoint, 0, len(endpointOpts))
	for _, it := range endpointOpts {
		if matchesFilter(it.Tag) {
			filteredEndpoints = append(filteredEndpoints, it)
			enqueueDialer(it.Options)
		}
	}

	for head := 0; head < len(queue); head++ {
		depTag := queue[head]
		idx, ok := shadowTLSByFullTag[depTag]
		if !ok || keepOutbound[idx] {
			continue
		}
		keepOutbound[idx] = true
		enqueueDialer(outboundOpts[idx].Options)
	}

	filteredOutbounds := make([]option.Outbound, 0, len(outboundOpts))
	for i, it := range outboundOpts {
		if keepOutbound[i] {
			filteredOutbounds = append(filteredOutbounds, it)
		}
	}
	return filteredOutbounds, filteredEndpoints
}

func getFirstLine(content string) (string, string) {
	first, rest, found := strings.Cut(content, "\n")
	first = strings.TrimSuffix(first, "\r")
	if !found {
		return first, ""
	}
	return first, rest
}

var (
	subscriptionInfoKnownPairPattern   = regexp.MustCompile(`^(upload|download|total|expire)[ \t]*=[ \t]*(-?\d*)$`)
	subscriptionInfoUnknownPairPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*[ \t]*=[ \t]*[a-zA-Z0-9._-]*$`)
)

func parseInfo(infoStr string) (adapter.SubscriptionInfo, bool) {
	trimmed := strings.TrimSpace(infoStr)
	if trimmed == "" {
		return adapter.SubscriptionInfo{}, false
	}
	trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
	if trimmed == "" {
		return adapter.SubscriptionInfo{}, false
	}
	var info adapter.SubscriptionInfo
	var matched bool
	for part := range strings.SplitSeq(trimmed, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if match := subscriptionInfoKnownPairPattern.FindStringSubmatch(part); match != nil {
			matched = true
			value := parser.StringToType[int64](match[2])
			switch match[1] {
			case "upload":
				info.Upload = value
			case "download":
				info.Download = value
			case "total":
				info.Total = value
			case "expire":
				info.Expire = value
			}
			continue
		}
		if !subscriptionInfoUnknownPairPattern.MatchString(part) {
			return adapter.SubscriptionInfo{}, false
		}
	}
	return info, matched
}
