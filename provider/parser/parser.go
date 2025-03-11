package parser

import (
	"context"
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type parsedSubscription struct {
	outbounds               []option.Outbound
	endpoints               []option.Endpoint
	generatedShadowTLSUsers map[int]bool
}

var subscriptionParsers = []func(ctx context.Context, content string) (parsedSubscription, error){
	wrapSubscriptionParser(ParseBoxSubscription),
	parseClashSubscription,
	wrapSubscriptionParser(ParseSIP008Subscription),
	wrapSubscriptionParser(ParseRawSubscription),
}

func wrapSubscriptionParser(fn func(ctx context.Context, content string) ([]option.Outbound, []option.Endpoint, error)) func(ctx context.Context, content string) (parsedSubscription, error) {
	return func(ctx context.Context, content string) (parsedSubscription, error) {
		outbounds, endpoints, err := fn(ctx, content)
		if err != nil {
			return parsedSubscription{}, err
		}
		return parsedSubscription{
			outbounds: outbounds,
			endpoints: endpoints,
		}, nil
	}
}

func ParseSubscription(ctx context.Context, content string, overrideDialerOptions *option.OverrideDialerOptions, overrideEndpointOptions *option.OverrideEndpointOptions, providerTag string) ([]option.Outbound, []option.Endpoint, error) {
	var pErr error
	for _, parser := range subscriptionParsers {
		parsed, err := parser(ctx, content)
		if len(parsed.outbounds) > 0 || len(parsed.endpoints) > 0 {
			tags := providerTags(parsed.outbounds, parsed.endpoints)
			return overrideOutbounds(parsed.outbounds, overrideDialerOptions, tags, providerTag, parsed.generatedShadowTLSUsers),
				overrideEndpoints(parsed.endpoints, overrideDialerOptions, overrideEndpointOptions, tags, providerTag),
				nil
		}
		pErr = E.Errors(pErr, err)
	}
	return nil, nil, E.Cause(pErr, "no servers found")
}

func providerTags(outbounds []option.Outbound, endpoints []option.Endpoint) []string {
	tags := make([]string, 0, len(outbounds)+len(endpoints))
	for _, outbound := range outbounds {
		tags = append(tags, outbound.Tag)
	}
	for _, endpoint := range endpoints {
		tags = append(tags, endpoint.Tag)
	}
	return tags
}

func overrideOutbounds(outbounds []option.Outbound, overrideDialerOptions *option.OverrideDialerOptions, tags []string, providerTag string, generatedShadowTLSUsers map[int]bool) []option.Outbound {
	var parsedOutbounds []option.Outbound
	for i, outbound := range outbounds {
		dialerOverride := overrideDialerOptions
		if generatedShadowTLSUsers[i] {
			dialerOverride = nil
		}
		switch outbound.Type {
		case C.TypeHTTP:
			options := outbound.Options.(*option.HTTPOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeSOCKS:
			options := outbound.Options.(*option.SOCKSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeTUIC:
			options := outbound.Options.(*option.TUICOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeVMess:
			options := outbound.Options.(*option.VMessOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeVLESS:
			options := outbound.Options.(*option.VLESSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeTrojan:
			options := outbound.Options.(*option.TrojanOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeHysteria:
			options := outbound.Options.(*option.HysteriaOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeShadowTLS:
			options := outbound.Options.(*option.ShadowTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeHysteria2:
			options := outbound.Options.(*option.Hysteria2OutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeAnyTLS:
			options := outbound.Options.(*option.AnyTLSOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeShadowsocks:
			options := outbound.Options.(*option.ShadowsocksOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeSnell:
			options := outbound.Options.(*option.SnellOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		case C.TypeNaive:
			options := outbound.Options.(*option.NaiveOutboundOptions)
			options.DialerOptions = overrideDialerOption(options.DialerOptions, dialerOverride, tags, providerTag)
			outbound.Options = options
		}
		parsedOutbounds = append(parsedOutbounds, outbound)
	}
	return parsedOutbounds
}

func isProviderTag(detour string, tags []string, providerTag string) bool {
	if common.Any(tags, func(tag string) bool {
		return detour == tag
	}) {
		return true
	}
	if providerTag != "" && common.Any(tags, func(tag string) bool {
		return detour == providerTag+"/"+tag
	}) {
		return true
	}
	return false
}

func overrideEndpoints(endpoints []option.Endpoint, overrideDialerOptions *option.OverrideDialerOptions, overrideEndpointOptions *option.OverrideEndpointOptions, tags []string, providerTag string) []option.Endpoint {
	if len(endpoints) == 0 {
		return nil
	}
	parsedEndpoints := make([]option.Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		var (
			dialerOptions          *option.DialerOptions
			onDemand               *bool
			preserveExternalDetour bool
		)
		switch options := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
			}
		case *option.TailscaleEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				for _, nested := range []*option.DialerOptions{options.DERPDialer, options.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						if common.Any(tags, func(tag string) bool {
							return nested.Detour.Tag == tag
						}) {
							if providerTag != "" {
								nested.Detour.Tag = providerTag + "/" + nested.Detour.Tag
							}
						}
					}
				}
			}
		case *option.NetBirdEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
				for _, nested := range []*option.DialerOptions{options.RelayDialer, options.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						if common.Any(tags, func(tag string) bool {
							return nested.Detour.Tag == tag
						}) {
							if providerTag != "" {
								nested.Detour.Tag = providerTag + "/" + nested.Detour.Tag
							}
						}
					}
				}
			}
		case *option.MASQUEClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.OpenVPNClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.OpenConnectEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.IKEv2ClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		case *option.SSTPClientEndpointOptions:
			if options != nil {
				dialerOptions = &options.DialerOptions
				onDemand = &options.OnDemand
				preserveExternalDetour = true
			}
		}
		if dialerOptions != nil {
			var externalDetour option.OutboundReference
			if preserveExternalDetour && dialerOptions.Detour.Tag != "" && !isProviderTag(dialerOptions.Detour.Tag, tags, providerTag) {
				externalDetour = dialerOptions.Detour
				dialerOptions.Detour = option.OutboundReference{}
			}
			*dialerOptions = overrideDialerOption(*dialerOptions, overrideDialerOptions, tags, providerTag)
			if externalDetour.Tag != "" {
				dialerOptions.Detour = externalDetour
			}
		}
		if onDemand != nil && overrideEndpointOptions != nil && overrideEndpointOptions.OnDemand != nil {
			*onDemand = *overrideEndpointOptions.OnDemand
		}
		parsedEndpoints = append(parsedEndpoints, ep)
	}
	return parsedEndpoints
}

func overrideDialerOption(options option.DialerOptions, overrideDialerOptions *option.OverrideDialerOptions, tags []string, providerTag string) option.DialerOptions {
	if options.Detour.Tag != "" {
		if common.Any(tags, func(tag string) bool {
			return options.Detour.Tag == tag
		}) {
			if providerTag != "" {
				options.Detour.Tag = providerTag + "/" + options.Detour.Tag
			}
		} else if providerTag == "" || !common.Any(tags, func(tag string) bool {
			return options.Detour.Tag == providerTag+"/"+tag
		}) {
			if len(options.Detour.Parameters) == 0 {
				options.Detour = option.OutboundReference{}
			}
		}
	}
	var defaultOptions option.OverrideDialerOptions
	if overrideDialerOptions == nil || reflect.DeepEqual(*overrideDialerOptions, defaultOptions) {
		return options
	}
	if overrideDialerOptions.Detour != nil && options.Detour.Tag == "" {
		options.Detour = *overrideDialerOptions.Detour
	}
	if overrideDialerOptions.BindInterface != nil {
		options.BindInterface = *overrideDialerOptions.BindInterface
	}
	if overrideDialerOptions.Inet4BindAddress != nil {
		options.Inet4BindAddress = overrideDialerOptions.Inet4BindAddress
	}
	if overrideDialerOptions.Inet6BindAddress != nil {
		options.Inet6BindAddress = overrideDialerOptions.Inet6BindAddress
	}
	if overrideDialerOptions.ProtectPath != nil {
		options.ProtectPath = *overrideDialerOptions.ProtectPath
	}
	if overrideDialerOptions.RoutingMark != nil {
		options.RoutingMark = *overrideDialerOptions.RoutingMark
	}
	if overrideDialerOptions.ReuseAddr != nil {
		options.ReuseAddr = *overrideDialerOptions.ReuseAddr
	}
	if overrideDialerOptions.ConnectTimeout != nil {
		options.ConnectTimeout = *overrideDialerOptions.ConnectTimeout
	}
	if overrideDialerOptions.TCPFastOpen != nil {
		options.TCPFastOpen = *overrideDialerOptions.TCPFastOpen
	}
	if overrideDialerOptions.TCPMultiPath != nil {
		options.TCPMultiPath = *overrideDialerOptions.TCPMultiPath
	}
	if overrideDialerOptions.UDPFragment != nil {
		options.UDPFragment = overrideDialerOptions.UDPFragment
	}
	if overrideDialerOptions.DomainResolver != nil {
		options.DomainResolver = overrideDialerOptions.DomainResolver
	}
	if overrideDialerOptions.NetworkStrategy != nil {
		options.NetworkStrategy = overrideDialerOptions.NetworkStrategy
	}
	if overrideDialerOptions.NetworkType != nil {
		options.NetworkType = *overrideDialerOptions.NetworkType
	}
	if overrideDialerOptions.FallbackNetworkType != nil {
		options.FallbackNetworkType = *overrideDialerOptions.FallbackNetworkType
	}
	if overrideDialerOptions.FallbackDelay != nil {
		options.FallbackDelay = *overrideDialerOptions.FallbackDelay
	}

	//nolint:staticcheck
	if overrideDialerOptions.DomainStrategy != nil {
		options.DomainStrategy = *overrideDialerOptions.DomainStrategy
	}
	return options
}
