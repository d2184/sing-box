package parser

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestParseVMessLinkSNI(t *testing.T) {
	link := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","sni":"example.com"}`))
	outbound, err := ParseSubscriptionLink(link)
	require.NoError(t, err)

	options := outbound.Options.(*option.VMessOutboundOptions)
	require.Equal(t, "192.0.2.1", options.Server)
	require.Equal(t, "example.com", options.TLS.ServerName)
}

func TestParseVMessLinkURLStyle(t *testing.T) {
	outbound, err := ParseSubscriptionLink("vmess://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=tcp#test")
	require.NoError(t, err)

	require.Equal(t, "test", outbound.Tag)
	options := outbound.Options.(*option.VMessOutboundOptions)
	require.Equal(t, "192.0.2.1", options.Server)
	require.Equal(t, uint16(443), options.ServerPort)
	require.Equal(t, "11111111-1111-1111-1111-111111111111", options.UUID)
}

func TestParseVMessLinkURLStyleWebsocket(t *testing.T) {
	outbound, err := ParseSubscriptionLink("vmess://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=ws&host=example.com&path=/ws")
	require.NoError(t, err)

	options := outbound.Options.(*option.VMessOutboundOptions)
	require.NotNil(t, options.Transport)
	require.Equal(t, C.V2RayTransportTypeWebsocket, options.Transport.Type)
	require.Equal(t, "/ws", options.Transport.WebsocketOptions.Path)
}

func TestParseVMessLinkURLStyleGRPC(t *testing.T) {
	outbound, err := ParseSubscriptionLink("vmess://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=grpc")
	require.NoError(t, err)

	options := outbound.Options.(*option.VMessOutboundOptions)
	require.NotNil(t, options.Transport)
	require.Equal(t, C.V2RayTransportTypeGRPC, options.Transport.Type)
}

func TestParseVMessLinkHostServerNameFallback(t *testing.T) {
	testCases := []struct {
		name       string
		link       string
		serverName string
	}{
		{
			"websocket host",
			`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"ws","host":"example.com"}`,
			"example.com",
		},
		{
			"http2 host",
			`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"h2","host":"example.com"}`,
			"example.com",
		},
		{
			"explicit sni",
			`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"ws","host":"host.example","sni":"sni.example"}`,
			"sni.example",
		},
		{
			"domain server",
			`{"add":"server.example","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"ws","host":"host.example"}`,
			"server.example",
		},
		{
			"grpc host",
			`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"grpc","host":"example.com"}`,
			"192.0.2.1",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			link := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(testCase.link))
			outbound, err := ParseSubscriptionLink(link)
			require.NoError(t, err)

			options := outbound.Options.(*option.VMessOutboundOptions)
			require.Equal(t, testCase.serverName, options.TLS.ServerName)
		})
	}
}

func TestParseVLESSLinkHostServerNameFallback(t *testing.T) {
	const linkPrefix = "vless://11111111-1111-1111-1111-111111111111@"
	testCases := []struct {
		name       string
		link       string
		serverName string
	}{
		{
			"websocket host",
			"192.0.2.1:443?security=tls&type=ws&host=example.com",
			"example.com",
		},
		{
			"http host",
			"192.0.2.1:443?security=tls&type=http&host=example.com",
			"example.com",
		},
		{
			"explicit sni",
			"192.0.2.1:443?security=tls&type=ws&host=host.example&sni=sni.example",
			"sni.example",
		},
		{
			"domain server",
			"server.example:443?security=tls&type=ws&host=host.example",
			"server.example",
		},
		{
			"reality",
			"192.0.2.1:443?security=reality&type=ws&host=example.com",
			"192.0.2.1",
		},
		{
			"grpc host",
			"192.0.2.1:443?security=tls&type=grpc&host=example.com",
			"192.0.2.1",
		},
		{
			"host with port",
			"192.0.2.1:443?security=tls&type=ws&host=example.com%3A443",
			"192.0.2.1",
		},
		{
			"multiple http hosts",
			"192.0.2.1:443?security=tls&type=http&host=one.example%2Ctwo.example",
			"192.0.2.1",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(linkPrefix + testCase.link)
			require.NoError(t, err)

			options := outbound.Options.(*option.VLESSOutboundOptions)
			require.Equal(t, testCase.serverName, options.TLS.ServerName)
		})
	}
}

func TestParseV2RayLinkHostServerNameFallbackRequiresTLS(t *testing.T) {
	vmessLink := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(`{"add":"192.0.2.1","port":"443","id":"11111111-1111-1111-1111-111111111111","net":"ws","host":"example.com"}`))
	vmessOutbound, err := ParseSubscriptionLink(vmessLink)
	require.NoError(t, err)
	require.Nil(t, vmessOutbound.Options.(*option.VMessOutboundOptions).TLS)

	vlessOutbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=ws&host=example.com")
	require.NoError(t, err)
	require.Nil(t, vlessOutbound.Options.(*option.VLESSOutboundOptions).TLS)
}

func TestParseHysteria2LinkOptions(t *testing.T) {
	outbound, err := ParseSubscriptionLink("hysteria2://password@192.0.2.1:443?sni=example.com&mport=40000-50000")
	require.NoError(t, err)

	options := outbound.Options.(*option.Hysteria2OutboundOptions)
	require.Equal(t, []string{"40000:50000"}, []string(options.ServerPorts))
	require.Equal(t, "example.com", options.TLS.ServerName)
}

func TestParseRawSubscriptionBase64AndTrim(t *testing.T) {
	raw := "  TROJAN://pass@example.com:443#node-1  \r\n\n  HY2://pass@example.com:443#node-2  \n"
	encoded := "  " + base64.StdEncoding.EncodeToString([]byte(raw)) + "\r\n"

	outbounds, endpoints, err := ParseRawSubscription(context.Background(), encoded)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 2)
	require.Equal(t, "node-1", outbounds[0].Tag)
	require.Equal(t, C.TypeTrojan, outbounds[0].Type)
	require.Equal(t, "node-2", outbounds[1].Tag)
	require.Equal(t, C.TypeHysteria2, outbounds[1].Type)
}

func TestParseGRPCServiceNameDoesNotOverwriteSNI(t *testing.T) {
	for range 16 {
		vlessOut, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=grpc&serviceName=mygrpc")
		require.NoError(t, err)
		vlessOpts := vlessOut.Options.(*option.VLESSOutboundOptions)
		require.Equal(t, "example.com", vlessOpts.TLS.ServerName)
		require.Equal(t, "mygrpc", vlessOpts.Transport.GRPCOptions.ServiceName)

		trojanOut, err := ParseSubscriptionLink("trojan://secret@example.com:443?type=grpc&serviceName=mygrpc&sni=sni.example.com")
		require.NoError(t, err)
		trojanOpts := trojanOut.Options.(*option.TrojanOutboundOptions)
		require.Equal(t, "sni.example.com", trojanOpts.TLS.ServerName)
		require.Equal(t, "mygrpc", trojanOpts.Transport.GRPCOptions.ServiceName)
	}
}

func TestParseVMessLinkFields(t *testing.T) {
	t.Run("URL style security=tls and alpn", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&alpn=h2,http/1.1&type=grpc&serviceName=svc")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VMessOutboundOptions)
		require.NotNil(t, opts.TLS)
		require.True(t, opts.TLS.Enabled)
		require.Equal(t, []string{"h2", "http/1.1"}, []string(opts.TLS.ALPN))
		require.Equal(t, "svc", opts.Transport.GRPCOptions.ServiceName)
	})

	t.Run("JSON grpc path, alpn, empty scy", func(t *testing.T) {
		payload := `{"add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","scy":"","tls":"tls","alpn":"h2","net":"grpc","path":"my-grpc"}`
		outbound, err := ParseSubscriptionLink("vmess://" + base64.RawURLEncoding.EncodeToString([]byte(payload)))
		require.NoError(t, err)
		opts := outbound.Options.(*option.VMessOutboundOptions)
		require.Equal(t, "auto", opts.Security)
		require.Equal(t, []string{"h2"}, []string(opts.TLS.ALPN))
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeGRPC, opts.Transport.Type)
		require.Equal(t, "my-grpc", opts.Transport.GRPCOptions.ServiceName)
	})

	t.Run("JSON net=http", func(t *testing.T) {
		payload := `{"add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","net":"http","host":"cdn.example.com","path":"/h2"}`
		outbound, err := ParseSubscriptionLink("vmess://" + base64.RawURLEncoding.EncodeToString([]byte(payload)))
		require.NoError(t, err)
		opts := outbound.Options.(*option.VMessOutboundOptions)
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTP, opts.Transport.Type)
		require.Equal(t, []string{"cdn.example.com"}, []string(opts.Transport.HTTPOptions.Host))
		require.Equal(t, "/h2", opts.Transport.HTTPOptions.Path)
	})
}

func TestParseHysteria2LinkAuthAndPortHopping(t *testing.T) {
	outbound, err := ParseSubscriptionLink("hy2://user:pass%20word%2B@[2001:db8::1]:443,5000-6000/?sni=example.com&up=100%20Mbps&down=200Mbps#hop")
	require.NoError(t, err)

	opts := outbound.Options.(*option.Hysteria2OutboundOptions)
	require.Equal(t, "hop", outbound.Tag)
	require.Equal(t, "2001:db8::1", opts.Server)
	require.Equal(t, uint16(443), opts.ServerPort)
	require.Equal(t, []string{"443", "5000:6000"}, []string(opts.ServerPorts))
	require.Equal(t, "user:pass word+", opts.Password)
	require.Equal(t, 100, opts.UpMbps)
	require.Equal(t, 200, opts.DownMbps)
}

func TestParseHysteriaLinkBandwidth(t *testing.T) {
	outbound, err := ParseSubscriptionLink("hysteria://example.com:443?up=100%20Mbps&down=200#hy1")
	require.NoError(t, err)

	opts := outbound.Options.(*option.HysteriaOutboundOptions)
	require.NotNil(t, opts.Up)
	require.Equal(t, uint64(100*1000*1000/8), opts.Up.Value())
	require.NotNil(t, opts.Down)
	require.Equal(t, uint64(200*1000*1000/8), opts.Down.Value())
}

func TestParseTuicLinkHeartbeat(t *testing.T) {
	outbound, err := ParseSubscriptionLink("tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443?heartbeat_interval=10000")
	require.NoError(t, err)
	opts := outbound.Options.(*option.TUICOutboundOptions)
	require.Equal(t, badoption.Duration(10*time.Second), opts.Heartbeat)
}

func TestParseAnyTLSLinkIgnoresTFO(t *testing.T) {
	outbound, err := ParseSubscriptionLink("anytls://secret@example.com:443?tfo=1")
	require.NoError(t, err)
	opts := outbound.Options.(*option.AnyTLSOutboundOptions)
	require.False(t, opts.TCPFastOpen)
}

func TestParseShadowsocksLinkPluginAlias(t *testing.T) {
	outbound, err := ParseSubscriptionLink("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss")
	require.NoError(t, err)
	opts := outbound.Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, "obfs-local", opts.Plugin)
	require.Equal(t, "obfs=http;obfs-host=example.com", opts.PluginOptions)
}

func TestParseV2RayTransportAndParams(t *testing.T) {
	t.Run("VLESS httpupgrade", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=TLS&type=httpupgrade&host=cdn.example.com&path=%2Fup#vless-hu")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VLESSOutboundOptions)
		require.NotNil(t, opts.TLS)
		require.True(t, opts.TLS.Enabled)
		require.Equal(t, "cdn.example.com", opts.TLS.ServerName)
		require.False(t, opts.TLS.UTLS.Enabled)
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTPUpgrade, opts.Transport.Type)
		require.Equal(t, "cdn.example.com", opts.Transport.HTTPUpgradeOptions.Host)
		require.Equal(t, "/up", opts.Transport.HTTPUpgradeOptions.Path)
	})

	t.Run("VLESS tcp headerType=http, flow, packetEncoding", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=TCP&headerType=HTTP&method=POST&host=a.example.com,b.example.com&path=%2Fedge&flow=XTLS-RPRX-VISION&packetEncoding=packet")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VLESSOutboundOptions)
		require.Equal(t, "xtls-rprx-vision", opts.Flow)
		require.NotNil(t, opts.PacketEncoding)
		require.Equal(t, "packetaddr", *opts.PacketEncoding)
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTP, opts.Transport.Type)
		require.Equal(t, "POST", opts.Transport.HTTPOptions.Method)
		require.Equal(t, []string{"a.example.com", "b.example.com"}, []string(opts.Transport.HTTPOptions.Host))
		require.Equal(t, "/edge", opts.Transport.HTTPOptions.Path)
	})

	t.Run("VLESS ws top-level ed/eh and packetEncoding=none", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&path=%2Fws&ed=2048&eh=X-Early-Data&packetEncoding=none")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VLESSOutboundOptions)
		require.NotNil(t, opts.PacketEncoding)
		require.Equal(t, "", *opts.PacketEncoding)
		require.Equal(t, uint32(2048), opts.Transport.WebsocketOptions.MaxEarlyData)
		require.Equal(t, "X-Early-Data", opts.Transport.WebsocketOptions.EarlyDataHeaderName)
	})

	t.Run("VLESS reality defaults uTLS when fp omitted", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=example.com&pbk=pub&sid=01")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VLESSOutboundOptions)
		require.True(t, opts.TLS.Reality.Enabled)
		require.True(t, opts.TLS.UTLS.Enabled)
		require.Empty(t, opts.TLS.UTLS.Fingerprint)
	})

	t.Run("Trojan httpupgrade and ws ed", func(t *testing.T) {
		huOut, err := ParseSubscriptionLink("trojan://secret@example.com:443?type=httpupgrade&host=cdn.example.com&path=%2Fup")
		require.NoError(t, err)
		huOpts := huOut.Options.(*option.TrojanOutboundOptions)
		require.NotNil(t, huOpts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTPUpgrade, huOpts.Transport.Type)
		require.Equal(t, "cdn.example.com", huOpts.Transport.HTTPUpgradeOptions.Host)
		require.Equal(t, "/up", huOpts.Transport.HTTPUpgradeOptions.Path)

		wsOut, err := ParseSubscriptionLink("trojan://secret@example.com:443?type=ws&path=%2Fws&ed=2048")
		require.NoError(t, err)
		wsOpts := wsOut.Options.(*option.TrojanOutboundOptions)
		require.Equal(t, uint32(2048), wsOpts.Transport.WebsocketOptions.MaxEarlyData)
		require.Equal(t, "Sec-WebSocket-Protocol", wsOpts.Transport.WebsocketOptions.EarlyDataHeaderName)
	})

	t.Run("VMess URL tcp headerType=http and packetEncoding", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vmess://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp&headerType=http&method=GET&host=cdn.example.com&path=%2Fhttp&packetEncoding=packet")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VMessOutboundOptions)
		require.Equal(t, "packetaddr", opts.PacketEncoding)
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTP, opts.Transport.Type)
		require.Equal(t, "GET", opts.Transport.HTTPOptions.Method)
		require.Equal(t, []string{"cdn.example.com"}, []string(opts.Transport.HTTPOptions.Host))
		require.Equal(t, "/http", opts.Transport.HTTPOptions.Path)
	})
}
