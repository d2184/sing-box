package parser

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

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
