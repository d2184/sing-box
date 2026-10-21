package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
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
	"github.com/sagernet/sing/common/json"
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
	ctx              context.Context
	fetchAccess      sync.Mutex
	workers          sync.WaitGroup
	cancel           context.CancelFunc
	logger           log.ContextLogger
	outbound         adapter.OutboundManager
	provider         adapter.ProviderManager
	cacheFile        adapter.CacheFile
	httpClient       *http.Client
	fetchTimeout     time.Duration
	maxResponseBytes int64
	hash             hash.HashType
	infoMu           sync.RWMutex
	lastEtag         string
	lastNodeOpts     []byte
	hasCachedContent bool
	lastUpdated      time.Time
	subscriptionInfo adapter.SubscriptionInfo
	ticker           *time.Ticker
	updating         atomic.Bool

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
	endpointMgr := service.FromContext[adapter.EndpointManager](ctx)
	logger := logFactory.NewLogger(F.ToString("provider/remote", "[", tag, "]"))
	url := options.URL
	return &ProviderRemote{
		Adapter:  provider.NewAdapter(ctx, router, outbound, endpointMgr, logFactory, logger, tag, C.ProviderTypeRemote, options.HealthCheck),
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

		//nolint:staticcheck
		downloadDetour: options.DownloadDetour,
	}, nil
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
	s.ticker = time.NewTicker(s.updateInterval)
	s.workers.Add(1)
	go func() { defer s.workers.Done(); s.loopUpdate() }()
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
	s.workers.Wait()
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if s.ticker != nil {
		s.ticker.Stop()
		s.ticker = nil
	}
	return common.Close(&s.Adapter)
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
				Detour: s.downloadDetour,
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
		var cacheContent []byte
		cacheSaved := true
		if hasInfo && len(s.lastNodeOpts) > 0 {
			cacheContent = encodeCachedContent(true, info, s.lastNodeOpts)
			if s.path != "" {
				if err := s.saveCacheFile(cacheContent); err != nil {
					cacheSaved = false
					s.logger.Error("save outbound provider cache file: ", err)
				}
			}
		}
		now := time.Now()
		s.infoMu.Lock()
		if hasInfo {
			s.subscriptionInfo = info
		}
		s.lastUpdated = now
		s.infoMu.Unlock()
		if s.cacheFile != nil && cacheSaved {
			if saveSub := s.cacheFile.LoadSubscription(s.Tag()); saveSub != nil {
				saveSub.LastUpdated = now
				saveSub.LastEtag = s.lastEtag
				saveSub.URLHash = s.urlHash[:]
				if s.path != "" {
					saveSub.Hash = s.hash
				} else if hasInfo && len(cacheContent) > 0 {
					saveSub.Content = cacheContent
				}
				if err := s.cacheFile.SaveSubscription(s.Tag(), saveSub); err != nil {
					cacheSaved = false
					s.logger.Error("save outbound provider cache file: ", err)
				}
			}
		}
		if !cacheSaved {
			s.lastEtag = ""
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
		return err
	}
	now := time.Now()
	etag := resp.Header.Get("Etag")
	s.infoMu.Lock()
	s.subscriptionInfo = info
	s.lastUpdated = now
	s.infoMu.Unlock()
	cacheSaved := true
	if (s.path != "" || s.cacheFile != nil) && len(s.lastNodeOpts) > 0 {
		cacheContent := encodeCachedContent(hasInfo, info, s.lastNodeOpts)
		if s.path != "" {
			if err := s.saveCacheFile(cacheContent); err != nil {
				cacheSaved = false
				s.logger.Error("save outbound provider cache file: ", err)
			}
		}
		if s.cacheFile != nil && cacheSaved {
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
			if err := s.cacheFile.SaveSubscription(s.Tag(), saveSub); err != nil {
				cacheSaved = false
				s.logger.Error("save outbound provider cache file: ", err)
			}
		}
	}
	if cacheSaved && (s.path == "" && s.cacheFile == nil || len(s.lastNodeOpts) > 0) {
		s.lastEtag = etag
	} else {
		s.lastEtag = ""
	}
	s.logger.Info("updated outbound provider ", s.Tag())
	return nil
}

func (s *ProviderRemote) loadCacheFile() (bool, error) {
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

const rawCacheHeader = "# sing-box-provider-raw: v1"

func decodeContent(contentRaw []byte) (string, adapter.SubscriptionInfo, bool, bool) {
	content, _ := parser.DecodeBase64URLSafe(string(contentRaw))
	isRaw := false
	firstLine, others := getFirstLine(content)
	if firstLine == rawCacheHeader {
		isRaw = true
		content = others
		firstLine, others = getFirstLine(content)
	}
	if info, ok := parseInfo(firstLine); ok {
		content, _ = parser.DecodeBase64URLSafe(others)
		return content, info, true, isRaw
	}
	return content, adapter.SubscriptionInfo{}, false, isRaw
}

func (s *ProviderRemote) loopUpdate() {
	s.ticker.Stop()
	select {
	case <-s.ticker.C:
	default:
	}
	if remaining := time.Until(func() time.Time {
		s.infoMu.RLock()
		defer s.infoMu.RUnlock()
		return s.lastUpdated
	}().Add(s.updateInterval)); remaining > 0 {
		s.ticker.Reset(remaining)
	} else {
		s.updateOnce()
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

func (s *ProviderRemote) saveCacheFile(content []byte) error {
	dir := filepath.Dir(s.path)
	err := filemanager.MkdirAll(s.ctx, dir, 0o755)
	if err != nil {
		return err
	}
	var suffix [8]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return err
	}
	tempPath := filepath.Join(dir, "."+filepath.Base(s.path)+".tmp-"+hex.EncodeToString(suffix[:]))
	file, err := filemanager.OpenFile(s.ctx, tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(content)
	closeErr := file.Close()
	if writeErr != nil {
		_ = filemanager.Remove(s.ctx, tempPath)
		return writeErr
	}
	if closeErr != nil {
		_ = filemanager.Remove(s.ctx, tempPath)
		return closeErr
	}
	if err = filemanager.Rename(s.ctx, tempPath, s.path); err != nil {
		_ = filemanager.Remove(s.ctx, tempPath)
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
	outboundOpts, endpointOpts, err := parser.ParseSubscription(s.ctx, content)
	if err != nil {
		return err
	}
	var source []byte
	if s.path != "" || s.cacheFile != nil {
		// Serialize before applying overrides, which mutate the node options in place.
		source = s.marshalRawNodes(outboundOpts, endpointOpts)
	}
	outboundOpts, endpointOpts = parser.ApplyOverrides(outboundOpts, endpointOpts, s.overrideDialer, s.overrideEndpoint, s.Tag())
	outboundOpts, endpointOpts = s.filterOptions(outboundOpts, endpointOpts)
	updateErr := s.UpdateNodes(outboundOpts, endpointOpts)
	s.UpdateGroups()
	if updateErr != nil {
		return updateErr
	}
	s.lastNodeOpts = source
	s.hasCachedContent = true
	return nil
}

func (s *ProviderRemote) marshalRawNodes(outbounds []option.Outbound, endpoints []option.Endpoint) []byte {
	source, err := json.MarshalContext(s.ctx, option.Options{
		Outbounds: outbounds,
		Endpoints: endpoints,
	})
	if err == nil {
		return source
	}
	validOutbounds := make([]option.Outbound, 0, len(outbounds))
	for _, outbound := range outbounds {
		if _, err := json.MarshalContext(s.ctx, &outbound); err != nil {
			s.logger.Warn("skip unserializable outbound ", outbound.Tag, " from cache: ", err)
			continue
		}
		validOutbounds = append(validOutbounds, outbound)
	}
	validEndpoints := make([]option.Endpoint, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if _, err := json.MarshalContext(s.ctx, &endpoint); err != nil {
			s.logger.Warn("skip unserializable endpoint ", endpoint.Tag, " from cache: ", err)
			continue
		}
		validEndpoints = append(validEndpoints, endpoint)
	}
	if len(validOutbounds) == 0 && len(validEndpoints) == 0 {
		s.logger.Warn("marshal outbound provider source: ", err)
		return nil
	}
	source, err = json.MarshalContext(s.ctx, option.Options{
		Outbounds: validOutbounds,
		Endpoints: validEndpoints,
	})
	if err != nil {
		s.logger.Warn("marshal outbound provider source: ", err)
		return nil
	}
	return source
}

func (s *ProviderRemote) filterOptions(outboundOpts []option.Outbound, endpointOpts []option.Endpoint) ([]option.Outbound, []option.Endpoint) {
	outboundOpts = common.Filter(outboundOpts, func(it option.Outbound) bool {
		return (s.exclude == nil || !s.exclude.MatchString(it.Tag)) && (s.include == nil || s.include.MatchString(it.Tag))
	})
	endpointOpts = common.Filter(endpointOpts, func(it option.Endpoint) bool {
		return (s.exclude == nil || !s.exclude.MatchString(it.Tag)) && (s.include == nil || s.include.MatchString(it.Tag))
	})
	return outboundOpts, endpointOpts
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
