package route

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type ruleStatusTestDNSRouter struct {
	adapter.DNSRouter
}

func (*ruleStatusTestDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

type ruleStatusTestDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (*ruleStatusTestDNSTransportManager) FakeIP() adapter.FakeIPTransport { return nil }

type ruleStatusTestRule struct {
	adapter.Rule
	action   adapter.RuleAction
	disabled bool
}

func (r *ruleStatusTestRule) Disabled() bool { return r.disabled }

func (r *ruleStatusTestRule) Action() adapter.RuleAction { return r.action }

func (*ruleStatusTestRule) String() string { return "" }

func (*ruleStatusTestRule) Match(*adapter.InboundContext) bool { return true }

func TestDisabledRuleFallsThroughPreMatchAndMatch(t *testing.T) {
	router := &Router{
		ctx:          context.Background(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		dns:          &ruleStatusTestDNSRouter{},
		dnsTransport: &ruleStatusTestDNSTransportManager{},
	}
	metadata := adapter.InboundContext{
		Network:     N.NetworkUDP,
		Destination: M.ParseSocksaddrHostPort("198.51.100.1", 443),
	}
	disabled := &ruleStatusTestRule{action: &R.RuleActionRoute{Outbound: "disabled"}, disabled: true}
	bypass := &ruleStatusTestRule{action: &R.RuleActionBypass{}}
	next := &ruleStatusTestRule{action: &R.RuleActionRoute{Outbound: "next"}}
	router.rules = []adapter.Rule{disabled, bypass, next}
	require.Equal(t, adapter.PreMatchBypass, router.PreMatch(metadata, nil).Action)
	matched, _, _, _, err := router.matchRule(context.Background(), &metadata, nil, nil)
	require.NoError(t, err)
	require.Same(t, next, matched)
}

func TestDisabledRuleReferenceReachability(t *testing.T) {
	runtime := []*ruleStatusTestRule{{disabled: true}, {}}
	routeOptions := []option.Rule{}
	dnsOptions := []option.DNSRule{}
	for _, tag := range []string{"disabled", "fallback"} {
		routeOptions = append(routeOptions, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RuleAction: option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: tag}}}}})
		dnsOptions = append(dnsOptions, option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{DNSRuleAction: option.DNSRuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.DNSRouteActionOptions{Server: tag}}}})
	}
	var outbounds, transports []string
	require.True(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", &outbounds, &transports))
	require.Equal(t, []string{"fallback"}, outbounds)
	require.True(t, collectDNSRuleReferences(enabledRuleOptions(dnsOptions, runtime), "", &outbounds, &transports))
	require.Equal(t, []string{"fallback"}, transports)
	runtime[1].disabled = true
	require.False(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", &outbounds, &transports))
	require.False(t, collectDNSRuleReferences(enabledRuleOptions(dnsOptions, runtime), "", &outbounds, &transports))
	runtime[0].disabled = false
	outbounds = nil
	require.True(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", &outbounds, &transports))
	require.Equal(t, []string{"disabled"}, outbounds)
}
