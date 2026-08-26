package parser

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestParseClashVLESSEncryption(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
proxies:
  - name: vless-unset
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
  - name: vless-none
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
    tls: true
  - name: vless-none-upper
    type: vless
    server: 192.0.2.3
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: NONE
    tls: true
  - name: vless-none-space
    type: vless
    server: 192.0.2.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: " none "
    tls: true
  - name: vless-empty
    type: vless
    server: 192.0.2.5
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: ""
    tls: true
  - name: vless-null
    type: vless
    server: 192.0.2.6
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: null
    tls: true
  - name: vless-mlkem
    type: vless
    server: 192.0.2.7
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
    tls: true
  - name: vless-auto
    type: vless
    server: 192.0.2.8
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: auto
    tls: true
  - name: socks-ok
    type: socks5
    server: 192.0.2.9
    port: 1080
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 7)

	wantTags := []string{
		"vless-unset",
		"vless-none",
		"vless-none-upper",
		"vless-none-space",
		"vless-empty",
		"vless-null",
		"socks-ok",
	}
	for i, tag := range wantTags {
		require.Equal(t, tag, outbounds[i].Tag)
		if tag == "socks-ok" {
			require.Equal(t, C.TypeSOCKS, outbounds[i].Type)
		} else {
			require.Equal(t, C.TypeVLESS, outbounds[i].Type)
			options, ok := outbounds[i].Options.(*option.VLESSOutboundOptions)
			require.True(t, ok)
			require.Equal(t, "11111111-1111-1111-1111-111111111111", options.UUID)
		}
	}
}

func TestClashConfigUnmarshalVLESSEncryption(t *testing.T) {
	var config ClashConfig
	err := yaml.Unmarshal([]byte(`
proxies:
  - name: vless-ok
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
  - name: vless-enc
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
  - name: trojan-ok
    type: trojan
    server: 192.0.2.3
    port: 443
    password: secret
`), &config)
	require.NoError(t, err)
	require.Len(t, config.Proxies, 3)

	require.Equal(t, C.TypeVLESS, config.Proxies[0].SingType)
	_, ok := config.Proxies[0].Options.(*VlessOption)
	require.True(t, ok)

	require.Equal(t, "vless-enc", config.Proxies[1].Name)
	require.Equal(t, "vless", config.Proxies[1].Type)
	require.Empty(t, config.Proxies[1].SingType)
	require.Nil(t, config.Proxies[1].Options)
	built := config.Proxies[1].Build()
	require.Empty(t, built.Type)
	require.Nil(t, built.Options)

	require.Equal(t, C.TypeTrojan, config.Proxies[2].SingType)
	require.NotNil(t, config.Proxies[2].Options)

	t.Run("reused ClashProxy clears stale state", func(t *testing.T) {
		var reused ClashProxy
		require.NoError(t, yaml.Unmarshal([]byte(`
name: vless-ok
type: vless
server: 192.0.2.1
port: 443
uuid: 11111111-1111-1111-1111-111111111111
`), &reused))
		require.Equal(t, C.TypeVLESS, reused.SingType)
		require.NotNil(t, reused.Options)

		require.NoError(t, yaml.Unmarshal([]byte(`
name: vless-enc
type: vless
server: 192.0.2.2
port: 443
uuid: 11111111-1111-1111-1111-111111111111
encryption: mlkem768x25519plus.native.0rtt.test-key
`), &reused))
		require.Empty(t, reused.SingType)
		require.Nil(t, reused.Options)
	})
}

func TestParseClashVLESSEncryptionYAMLValues(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
base_enc: &base_enc
  type: vless
  server: 192.0.2.1
  port: 443
  uuid: 11111111-1111-1111-1111-111111111111
  encryption: &enc_val mlkem768x25519plus.native.0rtt.test-key
proxies:
  - name: alias-enc
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: *enc_val
  - name: merge-inherited-enc
    <<: *base_enc
  - name: merge-override-none
    <<: *base_enc
    encryption: none
  - name: int-enc
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: 123
  - name: bool-enc
    type: vless
    server: 192.0.2.3
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: true
  - name: seq-enc
    type: vless
    server: 192.0.2.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: [none]
  - name: map-enc
    type: vless
    server: 192.0.2.5
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption:
      mode: none
  - name: sibling-ok
    type: trojan
    server: 192.0.2.6
    port: 443
    password: secret
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 2)
	require.Equal(t, "merge-override-none", outbounds[0].Tag)
	require.Equal(t, C.TypeVLESS, outbounds[0].Type)
	require.Equal(t, "sibling-ok", outbounds[1].Tag)
	require.Equal(t, C.TypeTrojan, outbounds[1].Type)

	t.Run("syntax error still fails", func(t *testing.T) {
		_, _, err := ParseClashSubscription(t.Context(), "proxies:\n  - [unclosed")
		require.Error(t, err)
	})
}

func TestParseClashVLESSEncryptionAllUnsupported(t *testing.T) {
	content := `
proxies:
  - name: vless-enc
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
`
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Empty(t, outbounds)
	require.Empty(t, endpoints)
}

func TestParseClashHysteria2ALPN(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
proxies:
  - name: hy2-out
    type: hysteria2
    server: 192.0.2.1
    port: 443
    password: "user:pass"
    alpn:
      - h3
      - h2
    skip-cert-verify: true
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	options, ok := outbounds[0].Options.(*option.Hysteria2OutboundOptions)
	require.True(t, ok)
	require.Equal(t, "user:pass", options.Password)
	require.NotNil(t, options.TLS)
	require.True(t, options.TLS.Enabled)
	require.True(t, options.TLS.Insecure)
	require.Equal(t, badoption.Listable[string]{"h3", "h2"}, options.TLS.ALPN)
}

func TestParseBoxSubscriptionVLESSEncryption(t *testing.T) {
	registry := outbound.NewRegistry()
	outbound.Register[option.VLESSOutboundOptions](registry, C.TypeVLESS, nil)
	ctx := service.ContextWith[option.OutboundOptionsRegistry](t.Context(), registry)

	t.Run("valid vless json", func(t *testing.T) {
		outbounds, endpoints, err := ParseBoxSubscription(ctx, `{"outbounds":[{"type":"vless","tag":"vless-ok","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}]}`)
		require.NoError(t, err)
		require.Empty(t, endpoints)
		require.Len(t, outbounds, 1)
	})

	for _, enc := range []string{"mlkem768x25519plus.native.0rtt.test-key", "none"} {
		t.Run("rejects unknown encryption field/"+enc, func(t *testing.T) {
			_, _, err := ParseBoxSubscription(ctx, `{"outbounds":[{"type":"vless","tag":"vless-enc","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","encryption":"`+enc+`"}]}`)
			require.Error(t, err)
			require.Contains(t, err.Error(), `unknown field "encryption"`)
		})
	}
}

func TestParseClashSnellObfsOptions(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: snell-out
    type: snell
    server: 127.0.0.1
    port: 1080
    psk: password
    version: 5
    udp: true
    obfs-opts:
      mode: http
      host: example.com
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	snellOptions, ok := outbounds[0].Options.(*option.SnellOutboundOptions)
	require.True(t, ok)
	require.Equal(t, 5, snellOptions.Version)
	require.Equal(t, option.NetworkList("tcp\nudp"), snellOptions.Network)
	require.Equal(t, "http", snellOptions.ObfsOptions.ObfsMode)
	require.Equal(t, "example.com", snellOptions.ObfsOptions.ObfsHost)
}

func TestParseClashTUICOptions(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: tuic-out
    type: tuic
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: 10000
    disable-mtu-discovery: true
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	tuicOpts := outbounds[0].Options.(*option.TUICOutboundOptions)
	require.Equal(t, badoption.Duration(10*time.Second), tuicOpts.Heartbeat)
	require.True(t, tuicOpts.DisablePathMTUDiscovery)
}

func TestParseClashHysteriaOptions(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: hy1-out
    type: hysteria
    server: example.com
    port: 443
    up: 100 Mbps
    down: "200"
    hop-interval: 30
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)

	hy1Opts := outbounds[0].Options.(*option.HysteriaOutboundOptions)
	require.Equal(t, badoption.Duration(30*time.Second), hy1Opts.HopInterval)
	require.NotNil(t, hy1Opts.Up)
	require.Equal(t, uint64(100*1000*1000/8), hy1Opts.Up.Value())
	require.NotNil(t, hy1Opts.Down)
	require.Equal(t, uint64(200*1000*1000/8), hy1Opts.Down.Value())
}

func TestParseClashHysteria2Options(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: hy2-out
    type: hysteria2
    server: example.com
    port: 443
    up: 100 Mbps
    down: 200 Mbps
    hop-interval: 30-60
    bbr-profile: aggressive
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)

	hy2Opts := outbounds[0].Options.(*option.Hysteria2OutboundOptions)
	require.Equal(t, badoption.Duration(30*time.Second), hy2Opts.HopInterval)
	require.Equal(t, badoption.Duration(60*time.Second), hy2Opts.HopIntervalMax)
	require.Equal(t, 100, hy2Opts.UpMbps)
	require.Equal(t, 200, hy2Opts.DownMbps)
	require.Equal(t, "aggressive", hy2Opts.BBRProfile)
}

func TestParseClashAnyTLSOptions(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: anytls-out
    type: anytls
    server: example.com
    port: 443
    password: pass
    tfo: true
    idle-session-check-interval: 30
    idle-session-timeout: 60
    client-metadata: my-client
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)

	anytlsOpts := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
	require.False(t, anytlsOpts.TCPFastOpen)
	require.Equal(t, badoption.Duration(30*time.Second), anytlsOpts.IdleSessionCheckInterval)
	require.Equal(t, badoption.Duration(60*time.Second), anytlsOpts.IdleSessionTimeout)
	require.Equal(t, "my-client", anytlsOpts.ClientMetadata)
}

func TestParseClashVLESSPacketEncodingNone(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: vless-none
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    packet-encoding: none
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)

	vlessOpts := outbounds[0].Options.(*option.VLESSOutboundOptions)
	require.NotNil(t, vlessOpts.PacketEncoding)
	require.Equal(t, "", *vlessOpts.PacketEncoding)
}

func TestParseClashShadowsocksV2RayPluginNoTLS(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: ss-v2ray-no-tls
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: false
      host: example.com
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)

	ssOpts := outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, "v2ray-plugin", ssOpts.Plugin)
	require.NotContains(t, ssOpts.PluginOptions, "tls")
}

func TestParseClashRealityDefaultUTLS(t *testing.T) {
	outbounds, _, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: vless-reality
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: example.com
    reality-opts:
      public-key: pub
      short-id: "01"
  - name: vless-tls
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: example.com
`)
	require.NoError(t, err)
	require.Len(t, outbounds, 2)

	realityOpts := outbounds[0].Options.(*option.VLESSOutboundOptions)
	require.NotNil(t, realityOpts.TLS.Reality)
	require.True(t, realityOpts.TLS.Reality.Enabled)
	require.NotNil(t, realityOpts.TLS.UTLS)
	require.True(t, realityOpts.TLS.UTLS.Enabled)
	require.Empty(t, realityOpts.TLS.UTLS.Fingerprint)

	tlsOpts := outbounds[1].Options.(*option.VLESSOutboundOptions)
	require.Nil(t, tlsOpts.TLS.UTLS)
}
