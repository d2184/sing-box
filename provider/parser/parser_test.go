package parser

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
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
			Detour: option.OutboundReference{Tag: "upstream"},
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
				Type: C.TypeNetBird,
				Tag:  "nb",
				Options: &option.NetBirdEndpointOptions{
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
				Type: C.TypeSSTPClient,
				Tag:  "sstp",
				Options: &option.SSTPClientEndpointOptions{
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
			{
				Type:    C.TypeSSTPServer,
				Tag:     "sstp-srv",
				Options: &option.SSTPServerEndpointOptions{},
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
		case *option.NetBirdEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.MASQUEClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenVPNClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenConnectEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.IKEv2ClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.SSTPClientEndpointOptions:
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
				[]string{"upstream", "wg", "ts", "nb", "masque", "ovpn", "oc", "ikev2", "sstp", "masque-srv", "ikev2-srv", "sstp-srv"},
				"sub",
			)
			require.Len(t, eps, 11)
			for _, ep := range eps[:8] {
				dialerOpts, onDemand := extract(t, ep)
				require.Equal(t, tc.wantOnDemand, onDemand, ep.Type)
				require.Equal(t, option.OutboundReference{Tag: "sub/upstream"}, dialerOpts.Detour, ep.Type)
				require.Equal(t, tc.wantBindIface, dialerOpts.BindInterface, ep.Type)
				require.True(t, dialerOpts.ReuseAddr, ep.Type)
			}
			require.Equal(t, &option.MASQUEServerEndpointOptions{}, eps[8].Options)
			require.Equal(t, &option.IKEv2ServerEndpointOptions{}, eps[9].Options)
			require.Equal(t, &option.SSTPServerEndpointOptions{}, eps[10].Options)
		})
	}
}

func TestOverrideEndpointsPreservesExternalDetour(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)
	endpoint.Register[option.SSTPClientEndpointOptions](epReg, C.TypeSSTPClient, nil)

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
				"type": "sstp-client",
				"tag": "sstp",
				"server": "192.0.2.5",
				"server_port": 443,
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

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{Detour: common.Ptr(option.OutboundReference{Tag: "fallback-egress"})},
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 5)

	mq := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, mq.Detour)
	require.True(t, mq.OnDemand)

	ovpn := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, ovpn.Detour)
	require.True(t, ovpn.OnDemand)

	oc := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, oc.Detour)
	require.True(t, oc.OnDemand)

	sstp := endpoints[3].Options.(*option.SSTPClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, sstp.Detour)
	require.True(t, sstp.OnDemand)

	mqEmpty := endpoints[4].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "fallback-egress"}, mqEmpty.Detour)
	require.True(t, mqEmpty.OnDemand)
}

func TestOverrideDialerOptionBindAddressCIDR(t *testing.T) {
	t.Parallel()
	orig4 := &option.BindAddress{Addr: netip.MustParseAddr("192.0.2.1")}
	orig6 := &option.BindAddress{Addr: netip.MustParseAddr("2001:db8::1")}
	base := option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{
			Inet4BindAddress: orig4,
			Inet6BindAddress: orig6,
		},
	}
	preserved := overrideDialerOption(base, &option.OverrideDialerOptions{}, nil, "")
	require.Equal(t, orig4, preserved.Inet4BindAddress)
	require.Equal(t, orig6, preserved.Inet6BindAddress)

	cidr4 := &option.BindAddress{Prefix: netip.MustParsePrefix("198.51.100.0/24")}
	cidr6 := &option.BindAddress{Prefix: netip.MustParsePrefix("2001:db8:1::/64")}
	overridden := overrideDialerOption(base, &option.OverrideDialerOptions{
		Inet4BindAddress: cidr4,
		Inet6BindAddress: cidr6,
	}, nil, "")
	require.Equal(t, cidr4, overridden.Inet4BindAddress)
	require.Equal(t, cidr6, overridden.Inet6BindAddress)
}

func TestParseSubscriptionNullYAMLDocumentDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"null", "~", "# comment only\n"} {
		t.Run(payload, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseSubscription(context.Background(), payload, nil, nil, "sub")
				require.ErrorContains(t, err, "no servers found")
			})
		})
	}
}

func TestOverrideEndpointsTailscaleNestedDialers(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.TailscaleEndpointOptions](epReg, C.TypeTailscale, nil)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](t.Context(), epReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "relay",
				"server": "192.0.2.10",
				"server_port": 443,
				"password": "secret"
			}
		],
		"endpoints": [
			{
				"type": "tailscale",
				"tag": "ts",
				"detour": "relay",
				"derp_dialer": {
					"detour": "relay",
					"bind_interface": "eth1"
				},
				"wireguard_dialer": {
					"detour": "corp-egress"
				}
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{
			BindInterface: new("en0"),
			Detour:        new(option.OutboundReference{Tag: "fallback-egress"}),
		},
		nil,
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 1)

	ts := endpoints[0].Options.(*option.TailscaleEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, ts.Detour)
	require.Equal(t, "en0", ts.BindInterface)
	require.NotNil(t, ts.DERPDialer)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, ts.DERPDialer.Detour)
	require.Equal(t, "eth1", ts.DERPDialer.BindInterface)
	require.NotNil(t, ts.WireGuardDialer)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, ts.WireGuardDialer.Detour)
	require.Empty(t, ts.WireGuardDialer.BindInterface)
}

func TestOverrideEndpointsNetBirdNestedDialers(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, nil)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](t.Context(), epReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "relay",
				"server": "192.0.2.10",
				"server_port": 443,
				"password": "secret"
			}
		],
		"endpoints": [
			{
				"type": "netbird",
				"tag": "nb-ext",
				"detour": "corp-control",
				"relay_dialer": {
					"detour": "relay",
					"bind_interface": "eth1"
				},
				"wireguard_dialer": {
					"detour": "corp-wg"
				}
			},
			{
				"type": "netbird",
				"tag": "nb-int",
				"detour": "relay"
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{
			BindInterface: new("en0"),
			Detour:        new(option.OutboundReference{Tag: "fallback-egress"}),
		},
		&option.OverrideEndpointOptions{OnDemand: new(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 2)

	nbExt := endpoints[0].Options.(*option.NetBirdEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-control"}, nbExt.Detour)
	require.Equal(t, "en0", nbExt.BindInterface)
	require.True(t, nbExt.OnDemand)
	require.NotNil(t, nbExt.RelayDialer)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, nbExt.RelayDialer.Detour)
	require.Equal(t, "eth1", nbExt.RelayDialer.BindInterface)
	require.NotNil(t, nbExt.WireGuardDialer)
	require.Equal(t, option.OutboundReference{Tag: "corp-wg"}, nbExt.WireGuardDialer.Detour)
	require.Empty(t, nbExt.WireGuardDialer.BindInterface)

	nbInt := endpoints[1].Options.(*option.NetBirdEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, nbInt.Detour)
	require.Equal(t, "en0", nbInt.BindInterface)
	require.True(t, nbInt.OnDemand)
}
