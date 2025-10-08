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

	"github.com/stretchr/testify/require"
)

type testStatusRule struct {
	adapter.Rule
	action   adapter.RuleAction
	disabled bool
}

func (r *testStatusRule) Match(*adapter.InboundContext) bool {
	return true
}

func (r *testStatusRule) String() string {
	return ""
}

func (r *testStatusRule) Disabled() bool {
	return r.disabled
}

func (r *testStatusRule) Action() adapter.RuleAction {
	return r.action
}

type testStatusDNSRouter struct {
	adapter.DNSRouter
}

func (testStatusDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) {
	return "", false
}

type testStatusDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (testStatusDNSTransportManager) FakeIP() adapter.FakeIPTransport {
	return nil
}

type testStatusOutboundManager struct {
	adapter.OutboundManager
}

func (testStatusOutboundManager) Outbound(string) (adapter.Outbound, bool) {
	return nil, false
}

func TestDisabledRuleFallsThroughPreMatchAndMatch(t *testing.T) {
	router := &Router{
		ctx:          context.Background(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     testStatusOutboundManager{},
		dns:          testStatusDNSRouter{},
		dnsTransport: testStatusDNSTransportManager{},
	}
	metadata := adapter.InboundContext{
		Destination: M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 443),
	}
	disabled := &testStatusRule{action: &R.RuleActionRoute{Outbound: "disabled"}, disabled: true}
	bypass := &testStatusRule{action: &R.RuleActionBypass{}}
	next := &testStatusRule{action: &R.RuleActionRoute{Outbound: "next"}}
	router.rules = []adapter.Rule{disabled, bypass, next}
	require.Equal(t, adapter.PreMatchBypass, router.PreMatch(metadata, nil).Action)
	matched, _, _, _, err := router.matchRule(context.Background(), &metadata, nil, nil)
	require.NoError(t, err)
	require.Same(t, next, matched)
}

func TestDisabledRuleReferenceReachability(t *testing.T) {
	runtime := []*testStatusRule{{disabled: true}, {}}
	routeOptions := []option.Rule{}
	dnsOptions := []option.DNSRule{}
	for _, tag := range []string{"disabled", "fallback"} {
		routeOptions = append(routeOptions, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RuleAction: option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: tag}}}})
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
