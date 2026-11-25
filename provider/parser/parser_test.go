package parser

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestOverrideDialerOptionPreservesDomainResolver(t *testing.T) {
	resolver := &option.DomainResolveOptions{Server: "dns-local"}
	timeout := badoption.Duration(5 * time.Second)
	var base option.DialerOptions
	base.DomainResolver = resolver
	got := overrideDialerOption(base, &option.OverrideDialerOptions{
		ConnectTimeout: &timeout,
	}, nil, "")
	require.Equal(t, resolver, got.DomainResolver)
	require.Equal(t, timeout, got.ConnectTimeout)

	newResolver := &option.DomainResolveOptions{Server: "dns-override"}
	got = overrideDialerOption(base, &option.OverrideDialerOptions{
		DomainResolver: newResolver,
	}, nil, "")
	require.Equal(t, newResolver, got.DomainResolver)
}

func TestParseBoxSubscriptionMalformedInputDoesNotPanic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		errPart string
	}{
		{"outbounds not array", `{"outbounds":"bad"}`, "outbounds must be an array"},
		{"outbound element null", `{"outbounds":[null]}`, "outbounds[0] must be an object"},
		{"outbound element scalar", `{"outbounds":[123]}`, "outbounds[0] must be an object"},
		{"outbound missing type", `{"outbounds":[{"tag":"a"}]}`, "missing type in outbounds[0]"},
		{"outbound non-string type", `{"outbounds":[{"type":123}]}`, "outbounds[0].type must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseBoxSubscription(context.Background(), tc.payload)
				require.ErrorContains(t, err, tc.errPart)
			})
		})
	}
}

func TestOverrideEndpoints(t *testing.T) {
	t.Parallel()
	newEndpoints := func(initialOnDemand bool) []option.Endpoint {
		dialer := option.DialerOptions{
			Detour: "upstream",
			AbstractDialerOptions: option.AbstractDialerOptions{
				BindInterface: "eth0",
				ReuseAddr:     true,
			},
		}
		return []option.Endpoint{
			{
				Type: C.TypeWireGuard,
				Tag:  "wg",
				Options: &option.WireGuardEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeTailscale,
				Tag:  "ts",
				Options: &option.TailscaleEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeMASQUEClient,
				Tag:  "masque",
				Options: &option.MASQUEClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenVPNClient,
				Tag:  "ovpn",
				Options: &option.OpenVPNClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenConnect,
				Tag:  "oc",
				Options: &option.OpenConnectEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeIKEv2Client,
				Tag:  "ikev2",
				Options: &option.IKEv2ClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type:    C.TypeMASQUEServer,
				Tag:     "masque-srv",
				Options: &option.MASQUEServerEndpointOptions{},
			},
			{
				Type:    C.TypeIKEv2Server,
				Tag:     "ikev2-srv",
				Options: &option.IKEv2ServerEndpointOptions{},
			},
		}
	}

	extract := func(t *testing.T, ep option.Endpoint) (option.DialerOptions, bool) {
		t.Helper()
		switch opts := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.TailscaleEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.MASQUEClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenVPNClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenConnectEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.IKEv2ClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		default:
			t.Fatalf("unexpected endpoint options type %T", ep.Options)
			return option.DialerOptions{}, false
		}
	}

	testCases := []struct {
		name            string
		initialOnDemand bool
		overrideDialer  *option.OverrideDialerOptions
		overrideEP      *option.OverrideEndpointOptions
		wantOnDemand    bool
		wantBindIface   string
	}{
		{
			name:            "nil override preserves false and qualifies internal detour",
			initialOnDemand: false,
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
		{
			name:            "nil override preserves true",
			initialOnDemand: true,
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "empty override preserves true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{},
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "explicit true overrides false and dialer override applies",
			initialOnDemand: false,
			overrideDialer: &option.OverrideDialerOptions{
				BindInterface: common.Ptr("en0"),
			},
			overrideEP:    &option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
			wantOnDemand:  true,
			wantBindIface: "en0",
		},
		{
			name:            "explicit false overrides true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			eps := overrideEndpoints(
				newEndpoints(tc.initialOnDemand),
				tc.overrideDialer,
				tc.overrideEP,
				[]string{"upstream", "wg", "ts", "masque", "ovpn", "oc", "ikev2", "masque-srv", "ikev2-srv"},
				"sub",
			)
			require.Len(t, eps, 8)
			for _, ep := range eps[:6] {
				dialerOpts, onDemand := extract(t, ep)
				require.Equal(t, tc.wantOnDemand, onDemand, ep.Type)
				require.Equal(t, "sub/upstream", dialerOpts.Detour, ep.Type)
				require.Equal(t, tc.wantBindIface, dialerOpts.BindInterface, ep.Type)
				require.True(t, dialerOpts.ReuseAddr, ep.Type)
			}
			require.Equal(t, &option.MASQUEServerEndpointOptions{}, eps[6].Options)
			require.Equal(t, &option.IKEv2ServerEndpointOptions{}, eps[7].Options)
		})
	}
}

func TestOverrideEndpointsPreservesExternalDetour(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](context.Background(), epReg)
	const payload = `{
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq",
				"server": "192.0.2.1",
				"server_port": 443,
				"detour": "corp-egress"
			},
			{
				"type": "openvpn-client",
				"tag": "ovpn",
				"server": "192.0.2.2",
				"server_port": 1194,
				"detour": "corp-egress"
			},
			{
				"type": "openconnect",
				"tag": "oc",
				"server": "https://192.0.2.3",
				"detour": "corp-egress"
			},
			{
				"type": "masque-client",
				"tag": "mq-empty-detour",
				"server": "192.0.2.4",
				"server_port": 443
			}
		]
	}`

	outbounds, endpoints, err := ParseSubscription(ctx, payload)
	require.NoError(t, err)
	_, endpoints = ApplyOverrides(
		outbounds,
		endpoints,
		&option.OverrideDialerOptions{Detour: common.Ptr("fallback-egress")},
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.Len(t, endpoints, 4)

	mq := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "corp-egress", mq.Detour)
	require.True(t, mq.OnDemand)

	ovpn := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, "corp-egress", ovpn.Detour)
	require.True(t, ovpn.OnDemand)

	oc := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, "corp-egress", oc.Detour)
	require.True(t, oc.OnDemand)

	mqEmpty := endpoints[3].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "fallback-egress", mqEmpty.Detour)
	require.True(t, mqEmpty.OnDemand)
}

func TestParseSubscriptionNullYAMLDocumentDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"null", "~", "# comment only\n"} {
		t.Run(payload, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseSubscription(context.Background(), payload)
				require.ErrorContains(t, err, "no servers found")
			})
		})
	}
}
