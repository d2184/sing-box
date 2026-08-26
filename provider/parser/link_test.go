package parser

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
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

func TestParseHysteria2LinkALPN(t *testing.T) {
	testCases := []struct {
		name           string
		link           string
		wantALPN       badoption.Listable[string]
		wantInsecure   bool
		wantServerName string
		wantDisableSNI bool
		wantPort       uint16
	}{
		{
			name:           "unset",
			link:           "hysteria2://password@example.com",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "bare alpn key",
			link:           "hy2://password@example.com:443?alpn",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "empty alpn",
			link:           "hysteria2://password@example.com:443?alpn=",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "whitespace only alpn",
			link:           "hy2://password@example.com:443?alpn=%20%20",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "commas only alpn",
			link:           "hysteria2://password@example.com:443?alpn=,,,",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "commas and whitespace alpn",
			link:           "hy2://password@example.com:443?alpn=,%20,,",
			wantALPN:       nil,
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "single h3 with insecure and sni",
			link:           "hysteria2://password@192.0.2.1:39005?alpn=h3&security=tls&sni=www.bing.com&insecure=1",
			wantALPN:       badoption.Listable[string]{"h3"},
			wantInsecure:   true,
			wantServerName: "www.bing.com",
			wantPort:       39005,
		},
		{
			name:           "custom alpn with disable_sni",
			link:           "hy2://password@192.0.2.1?sni=cert.example&disable_sni=1&alpn=custom-alpn",
			wantALPN:       badoption.Listable[string]{"custom-alpn"},
			wantServerName: "cert.example",
			wantDisableSNI: true,
			wantPort:       443,
		},
		{
			name:           "trailing comma",
			link:           "hysteria2://password@example.com:443?alpn=h3,",
			wantALPN:       badoption.Listable[string]{"h3"},
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "multiple values with spaces",
			link:           "hy2://password@example.com:443?alpn=h3,%20h2",
			wantALPN:       badoption.Listable[string]{"h3", "h2"},
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "empty elements trimmed",
			link:           "hysteria2://password@example.com:443?alpn=,h3,,h2,",
			wantALPN:       badoption.Listable[string]{"h3", "h2"},
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "percent-encoded comma",
			link:           "hy2://password@example.com:443?alpn=h3%2Ch2",
			wantALPN:       badoption.Listable[string]{"h3", "h2"},
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "duplicate entries preserved",
			link:           "hysteria2://password@example.com:443?alpn=h3,h3",
			wantALPN:       badoption.Listable[string]{"h3", "h3"},
			wantServerName: "example.com",
			wantPort:       443,
		},
		{
			name:           "duplicate alpn query keeps first",
			link:           "hysteria2://password@example.com:443?alpn=h3&alpn=h2",
			wantALPN:       badoption.Listable[string]{"h3"},
			wantServerName: "example.com",
			wantPort:       443,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(tc.link)
			require.NoError(t, err)
			require.Equal(t, C.TypeHysteria2, outbound.Type)

			options, ok := outbound.Options.(*option.Hysteria2OutboundOptions)
			require.True(t, ok)
			require.NotNil(t, options.TLS)
			require.True(t, options.TLS.Enabled)
			if tc.wantALPN == nil {
				require.Nil(t, options.TLS.ALPN)
			} else {
				require.Equal(t, tc.wantALPN, options.TLS.ALPN)
			}
			require.Equal(t, tc.wantInsecure, options.TLS.Insecure)
			require.Equal(t, tc.wantServerName, options.TLS.ServerName)
			require.Equal(t, tc.wantDisableSNI, options.TLS.DisableSNI)
			require.Equal(t, tc.wantPort, options.ServerPort)
		})
	}
}

func TestParseHysteria2LinkAuthentication(t *testing.T) {
	testCases := []struct {
		name         string
		link         string
		wantPassword string
		wantObfsPass string
		wantErr      bool
	}{
		{
			name:         "no userinfo",
			link:         "hysteria2://example.com:443",
			wantPassword: "",
		},
		{
			name:         "single password",
			link:         "hysteria2://pass@example.com:443",
			wantPassword: "pass",
		},
		{
			name:         "userpass",
			link:         "hy2://user:pass@example.com:443",
			wantPassword: "user:pass",
		},
		{
			name:         "user with empty password",
			link:         "hysteria2://user:@example.com:443",
			wantPassword: "user:",
		},
		{
			name:         "empty user with password",
			link:         "hysteria2://:pass@example.com:443",
			wantPassword: ":pass",
		},
		{
			name:         "colon only",
			link:         "hysteria2://:@example.com:443",
			wantPassword: ":",
		},
		{
			name:         "multiple colons",
			link:         "hy2://user:p:a:ss@example.com:443",
			wantPassword: "user:p:a:ss",
		},
		{
			name:         "percent-encoded colon",
			link:         "hysteria2://user%3Apass@example.com:443",
			wantPassword: "user:pass",
		},
		{
			name:         "percent-encoded special chars",
			link:         "hysteria2://us%40er:p%3Ass%40word@example.com:443",
			wantPassword: "us@er:p:ss@word",
		},
		{
			name:         "percent-encoded percent",
			link:         "hysteria2://p%252Fss@example.com:443",
			wantPassword: "p%2Fss",
		},
		{
			name:         "plus preserved",
			link:         "hy2://a+b:c+d@example.com:443",
			wantPassword: "a+b:c+d",
		},
		{
			name:         "independent from obfs-password",
			link:         "hysteria2://user:pass@example.com:443?obfs=salamander&obfs-password=obfs-secret",
			wantPassword: "user:pass",
			wantObfsPass: "obfs-secret",
		},
		{
			name:    "invalid userinfo escape",
			link:    "hysteria2://user%ZZ:pass@example.com:443",
			wantErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(tc.link)
			if tc.wantErr {
				require.Error(t, err)
				require.Equal(t, option.Outbound{}, outbound)
				return
			}
			require.NoError(t, err)
			require.Equal(t, C.TypeHysteria2, outbound.Type)
			options := outbound.Options.(*option.Hysteria2OutboundOptions)
			require.Equal(t, tc.wantPassword, options.Password)
			if tc.wantObfsPass != "" {
				require.NotNil(t, options.Obfs)
				require.Equal(t, C.Hysteria2ObfsTypeSalamander, options.Obfs.Type)
				require.Equal(t, tc.wantObfsPass, options.Obfs.Password)
			}
		})
	}
}

func TestParseVLESSLinkEncryption(t *testing.T) {
	const testUUID = "11111111-1111-1111-1111-111111111111"
	const testKey = "mlkem768x25519plus.native.0rtt.secret-test-key"

	allowedCases := []struct {
		name         string
		query        string
		wantTLS      bool
		wantReality  bool
		wantFlow     string
		wantInsecure bool
	}{
		{
			name:    "unset with reality and vision",
			query:   "security=reality&sni=www.cloudflare.com&fp=chrome&pbk=test-pbk&sid=0102&flow=xtls-rprx-vision",
			wantTLS: true, wantReality: true, wantFlow: "xtls-rprx-vision",
		},
		{
			name:    "empty encryption",
			query:   "encryption=&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:    "none lowercase",
			query:   "encryption=none&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:    "none uppercase",
			query:   "encryption=NONE&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:    "none mixed case",
			query:   "encryption=None&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:    "none with whitespace",
			query:   "encryption=%20none%20&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:    "whitespace only",
			query:   "encryption=%20%09&security=tls&sni=example.com",
			wantTLS: true,
		},
		{
			name:  "plain without tls",
			query: "encryption=none",
		},
		{
			name:    "duplicate allowed encryption",
			query:   "encryption=none&encryption=&security=tls&insecure=1",
			wantTLS: true, wantInsecure: true,
		},
	}

	for _, tc := range allowedCases {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			link := "vless://" + testUUID + "@example.com:443?" + tc.query + "#ok"
			outbound, err := ParseSubscriptionLink(link)
			require.NoError(t, err)
			require.Equal(t, C.TypeVLESS, outbound.Type)
			require.Equal(t, "ok", outbound.Tag)

			options := outbound.Options.(*option.VLESSOutboundOptions)
			require.Equal(t, testUUID, options.UUID)
			require.Equal(t, tc.wantFlow, options.Flow)
			if tc.wantTLS {
				require.NotNil(t, options.TLS)
				require.True(t, options.TLS.Enabled)
				require.Equal(t, tc.wantReality, options.TLS.Reality.Enabled)
				require.Equal(t, tc.wantInsecure, options.TLS.Insecure)
			} else {
				require.Nil(t, options.TLS)
			}
		})
	}

	rejectedCases := []struct {
		name        string
		query       string
		wantErrText string
	}{
		{
			name:        "mlkem 0rtt with reality",
			query:       "encryption=" + testKey + "&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=test-pbk",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "mlkem 1rtt",
			query:       "encryption=mlkem768x25519plus.native.1rtt.secret-test-key&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "auto",
			query:       "encryption=auto&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "zero",
			query:       "encryption=zero&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "aes-128-gcm",
			query:       "encryption=aes-128-gcm&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "unknown",
			query:       "encryption=unknown",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "comma list",
			query:       "encryption=none,other&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "duplicate key unsupported second",
			query:       "encryption=none&encryption=" + testKey + "&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "duplicate key unsupported first",
			query:       "encryption=" + testKey + "&encryption=none&security=tls",
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "unsupported without tls",
			query:       "encryption=" + testKey,
			wantErrText: "unsupported VLESS encryption",
		},
		{
			name:        "malformed encryption escape",
			query:       "encryption=%ZZ&security=tls",
			wantErrText: "invalid VLESS query",
		},
		{
			name:        "malformed unrelated query escape",
			query:       "security=tls&foo=%ZZ",
			wantErrText: "invalid VLESS query",
		},
		{
			name:        "semicolon separator in query",
			query:       "encryption=none;security=tls",
			wantErrText: "invalid VLESS query",
		},
	}

	for _, tc := range rejectedCases {
		t.Run("rejected/"+tc.name, func(t *testing.T) {
			link := "vless://" + testUUID + "@example.com:443?" + tc.query + "#bad"
			outbound, err := ParseSubscriptionLink(link)
			require.Error(t, err)
			require.Equal(t, option.Outbound{}, outbound)
			require.Contains(t, err.Error(), tc.wantErrText)
			require.NotContains(t, err.Error(), testKey)
			require.NotContains(t, err.Error(), "secret-test-key")
			require.NotContains(t, err.Error(), testUUID)
			require.NotContains(t, err.Error(), "vless://")
		})
	}
}

func TestParseRawSubscriptionVLESSEncryption(t *testing.T) {
	validVLESS := "vless://11111111-1111-1111-1111-111111111111@vless-ok.example:443?encryption=none&security=tls#vless-ok"
	unsupportedVLESS := "vless://11111111-1111-1111-1111-111111111111@vless-enc.example:443?encryption=mlkem768x25519plus.native.0rtt.test-key&security=reality#vless-enc"
	validTrojan := "trojan://secret@trojan-ok.example:443?sni=trojan-ok.example#trojan-ok"

	testCases := []struct {
		name      string
		content   string
		wantTags  []string
		wantTypes []string
		wantErr   bool
	}{
		{
			name:      "single valid vless",
			content:   validVLESS,
			wantTags:  []string{"vless-ok"},
			wantTypes: []string{C.TypeVLESS},
		},
		{
			name:    "single unsupported vless",
			content: unsupportedVLESS,
			wantErr: true,
		},
		{
			name:      "mixed valid before and after unsupported",
			content:   strings.Join([]string{validVLESS, unsupportedVLESS, validTrojan}, "\n"),
			wantTags:  []string{"vless-ok", "trojan-ok"},
			wantTypes: []string{C.TypeVLESS, C.TypeTrojan},
		},
		{
			name:      "unsupported first with crlf",
			content:   strings.Join([]string{unsupportedVLESS, validTrojan, validVLESS}, "\r\n"),
			wantTags:  []string{"trojan-ok", "vless-ok"},
			wantTypes: []string{C.TypeTrojan, C.TypeVLESS},
		},
		{
			name:    "all unsupported",
			content: strings.Join([]string{unsupportedVLESS, unsupportedVLESS}, "\n"),
			wantErr: true,
		},
	}

	for _, tc := range testCases {
		for _, encoded := range []bool{false, true} {
			mode := "plain"
			content := tc.content
			if encoded {
				mode = "base64"
				content = base64.StdEncoding.EncodeToString([]byte(tc.content))
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				outbounds, endpoints, err := ParseRawSubscription(t.Context(), content)
				require.Empty(t, endpoints)
				if tc.wantErr {
					require.Error(t, err)
					require.Empty(t, outbounds)
					return
				}
				require.NoError(t, err)
				require.Len(t, outbounds, len(tc.wantTags))
				for i := range tc.wantTags {
					require.Equal(t, tc.wantTags[i], outbounds[i].Tag)
					require.Equal(t, tc.wantTypes[i], outbounds[i].Type)
					require.NotNil(t, outbounds[i].Options)
				}
			})
		}
	}
}

func TestParseSubscriptionLinkInsecureAliases(t *testing.T) {
	protocols := []struct {
		name      string
		buildLink func(query string) string
	}{
		{
			name: "tuic",
			buildLink: func(query string) string {
				return "tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443" + query
			},
		},
		{
			name: "trojan",
			buildLink: func(query string) string {
				return "trojan://pass@example.com:443" + query
			},
		},
		{
			name: "vless",
			buildLink: func(query string) string {
				if query == "" {
					return "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls"
				}
				return "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&" + strings.TrimPrefix(query, "?")
			},
		},
		{
			name: "vmess-uri",
			buildLink: func(query string) string {
				userInfo := base64.RawURLEncoding.EncodeToString([]byte("11111111-1111-1111-1111-111111111111"))
				if query == "" {
					return "vmess://" + userInfo + "@example.com:443?tls=tls"
				}
				return "vmess://" + userInfo + "@example.com:443?tls=tls&" + strings.TrimPrefix(query, "?")
			},
		},
		{
			name: "vmess-json",
			buildLink: func(query string) string {
				fields := []string{
					`"add":"example.com"`,
					`"port":"443"`,
					`"id":"11111111-1111-1111-1111-111111111111"`,
					`"tls":"tls"`,
				}
				if query != "" {
					values, err := url.ParseQuery(strings.TrimPrefix(query, "?"))
					require.NoError(t, err)
					for k, vals := range values {
						fields = append(fields, fmt.Sprintf("%q:%q", k, vals[0]))
					}
				}
				return "vmess://" + base64.RawURLEncoding.EncodeToString([]byte("{"+strings.Join(fields, ",")+"}"))
			},
		},
		{
			name: "hysteria",
			buildLink: func(query string) string {
				return "hysteria://example.com:443" + query
			},
		},
		{
			name: "hysteria2",
			buildLink: func(query string) string {
				return "hysteria2://pass@example.com:443" + query
			},
		},
		{
			name: "hy2",
			buildLink: func(query string) string {
				return "hy2://pass@example.com:443" + query
			},
		},
		{
			name: "anytls",
			buildLink: func(query string) string {
				return "anytls://pass@example.com:443" + query
			},
		},
	}

	aliases := []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"}
	valueCases := []struct {
		value string
		want  bool
	}{
		{"1", true},
		{"true", true},
		{"0", false},
		{"false", false},
		{"", false},
		{"TRUE", false},
		{"True", false},
		{"yes", false},
		{"on", false},
	}

	for _, proto := range protocols {
		t.Run(proto.name+"/unset", func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(proto.buildLink(""))
			require.NoError(t, err)
			tlsOptions := outbound.Options.(option.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
			require.NotNil(t, tlsOptions)
			require.False(t, tlsOptions.Insecure)
		})
		for _, alias := range aliases {
			for _, vc := range valueCases {
				t.Run(fmt.Sprintf("%s/%s=%s", proto.name, alias, vc.value), func(t *testing.T) {
					outbound, err := ParseSubscriptionLink(proto.buildLink("?" + alias + "=" + vc.value))
					require.NoError(t, err)
					tlsOptions := outbound.Options.(option.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
					require.NotNil(t, tlsOptions)
					require.Equal(t, vc.want, tlsOptions.Insecure)
				})
			}
		}
		t.Run(proto.name+"/mixed-aliases-logical-or", func(t *testing.T) {
			for _, query := range []string{
				"?insecure=0&allowInsecure=1",
				"?allowInsecure=1&insecure=0",
				"?skip-cert-verify=false&allow_insecure=true",
			} {
				outbound, err := ParseSubscriptionLink(proto.buildLink(query))
				require.NoError(t, err)
				tlsOptions := outbound.Options.(option.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
				require.NotNil(t, tlsOptions)
				require.True(t, tlsOptions.Insecure)
			}
		})
	}

	t.Run("non-tls vless and vmess ignore insecure aliases", func(t *testing.T) {
		for _, alias := range aliases {
			vlessOutbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@example.com:443?" + alias + "=1")
			require.NoError(t, err)
			require.Nil(t, vlessOutbound.Options.(*option.VLESSOutboundOptions).TLS)

			vmessUserInfo := base64.RawURLEncoding.EncodeToString([]byte("11111111-1111-1111-1111-111111111111"))
			vmessURIOutbound, err := ParseSubscriptionLink("vmess://" + vmessUserInfo + "@example.com:443?" + alias + "=1")
			require.NoError(t, err)
			require.Nil(t, vmessURIOutbound.Options.(*option.VMessOutboundOptions).TLS)

			vmessJSON := fmt.Sprintf(`{"add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111",%q:"1"}`, alias)
			vmessJSONOutbound, err := ParseSubscriptionLink("vmess://" + base64.RawURLEncoding.EncodeToString([]byte(vmessJSON)))
			require.NoError(t, err)
			require.Nil(t, vmessJSONOutbound.Options.(*option.VMessOutboundOptions).TLS)
		}
	})
}

func TestParseSubscriptionLinkALPN(t *testing.T) {
	protocols := []struct {
		name      string
		buildLink func(alpn string) string
	}{
		{
			name: "tuic",
			buildLink: func(alpn string) string {
				return "tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443?alpn=" + alpn
			},
		},
		{
			name: "trojan",
			buildLink: func(alpn string) string {
				return "trojan://pass@example.com:443?alpn=" + alpn
			},
		},
		{
			name: "vless",
			buildLink: func(alpn string) string {
				return "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&alpn=" + alpn
			},
		},
		{
			name: "vmess-uri",
			buildLink: func(alpn string) string {
				userInfo := base64.RawURLEncoding.EncodeToString([]byte("11111111-1111-1111-1111-111111111111"))
				return "vmess://" + userInfo + "@example.com:443?tls=tls&alpn=" + alpn
			},
		},
		{
			name: "vmess-json",
			buildLink: func(alpn string) string {
				unescaped, err := url.QueryUnescape(alpn)
				require.NoError(t, err)
				payload := fmt.Sprintf(`{"add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","tls":"tls","alpn":%q}`, unescaped)
				return "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(payload))
			},
		},
		{
			name: "hysteria",
			buildLink: func(alpn string) string {
				return "hysteria://example.com:443?alpn=" + alpn
			},
		},
		{
			name: "hysteria2",
			buildLink: func(alpn string) string {
				return "hysteria2://pass@example.com:443?alpn=" + alpn
			},
		},
		{
			name: "hy2",
			buildLink: func(alpn string) string {
				return "hy2://pass@example.com:443?alpn=" + alpn
			},
		},
		{
			name: "anytls",
			buildLink: func(alpn string) string {
				return "anytls://pass@example.com:443?alpn=" + alpn
			},
		},
	}

	alpnCases := []struct {
		name string
		raw  string
		want badoption.Listable[string]
	}{
		{name: "empty", raw: "", want: nil},
		{name: "commas-and-spaces", raw: ",%20,,", want: nil},
		{name: "single", raw: "h3", want: badoption.Listable[string]{"h3"}},
		{name: "multi-with-blanks", raw: ",%20h2%20,,http/1.1,", want: badoption.Listable[string]{"h2", "http/1.1"}},
	}

	for _, proto := range protocols {
		for _, ac := range alpnCases {
			t.Run(proto.name+"/"+ac.name, func(t *testing.T) {
				outbound, err := ParseSubscriptionLink(proto.buildLink(ac.raw))
				require.NoError(t, err)
				tlsOptions := outbound.Options.(option.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
				require.NotNil(t, tlsOptions)
				if ac.want == nil {
					require.Nil(t, tlsOptions.ALPN)
				} else {
					require.Equal(t, ac.want, tlsOptions.ALPN)
				}
			})
		}
	}
}

func TestParseHysteria2LinkDisableSNI(t *testing.T) {
	testCases := []struct {
		name           string
		link           string
		wantDisableSNI bool
		wantServerName string
		wantInsecure   bool
	}{
		{
			name:           "hy2 disable_sni=1",
			link:           "hy2://password@node.example:443?disable_sni=1",
			wantDisableSNI: true,
			wantServerName: "node.example",
		},
		{
			name:           "hy2 disable_sni=true",
			link:           "hy2://password@node.example:443?disable_sni=true",
			wantDisableSNI: true,
			wantServerName: "node.example",
		},
		{
			name:           "hysteria2 disable_sni=1",
			link:           "hysteria2://password@node.example:443?disable_sni=1",
			wantDisableSNI: true,
			wantServerName: "node.example",
		},
		{
			name:           "hysteria2 disable_sni=true",
			link:           "hysteria2://password@node.example:443?disable_sni=true",
			wantDisableSNI: true,
			wantServerName: "node.example",
		},
		{
			name:           "default unset",
			link:           "hy2://password@node.example:443",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "disable_sni=0",
			link:           "hy2://password@node.example:443?disable_sni=0",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "disable_sni=false",
			link:           "hysteria2://password@node.example:443?disable_sni=false",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "disable_sni empty",
			link:           "hy2://password@node.example:443?disable_sni=",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "disable_sni uppercase TRUE ignored",
			link:           "hy2://password@node.example:443?disable_sni=TRUE",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "hyphenated disable-sni ignored",
			link:           "hy2://password@node.example:443?disable-sni=1",
			wantDisableSNI: false,
			wantServerName: "node.example",
		},
		{
			name:           "explicit sni preserved",
			link:           "hy2://password@192.0.2.1:443?sni=cert.example&disable_sni=1",
			wantDisableSNI: true,
			wantServerName: "cert.example",
		},
		{
			name:           "ip host without sni preserved",
			link:           "hy2://password@192.0.2.1:443?disable_sni=1",
			wantDisableSNI: true,
			wantServerName: "192.0.2.1",
		},
		{
			name:           "insecure preserved",
			link:           "hy2://password@node.example:443?insecure=1&disable_sni=1",
			wantDisableSNI: true,
			wantServerName: "node.example",
			wantInsecure:   true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(tc.link)
			require.NoError(t, err)
			require.Equal(t, C.TypeHysteria2, outbound.Type)

			options, ok := outbound.Options.(*option.Hysteria2OutboundOptions)
			require.True(t, ok)
			require.NotNil(t, options.TLS)
			require.True(t, options.TLS.Enabled)
			require.Equal(t, tc.wantDisableSNI, options.TLS.DisableSNI)
			require.Equal(t, tc.wantServerName, options.TLS.ServerName)
			require.Equal(t, tc.wantInsecure, options.TLS.Insecure)
		})
	}
}

func TestParseTUICLinkHeartbeatInterval(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name  string
		query string
		want  time.Duration
	}{
		{name: "milliseconds integer", query: "?heartbeat_interval=10000", want: 10 * time.Second},
		{name: "non-second milliseconds integer", query: "?heartbeat_interval=1500", want: 1500 * time.Millisecond},
		{name: "duration seconds", query: "?heartbeat_interval=10s", want: 10 * time.Second},
		{name: "duration milliseconds", query: "?heartbeat_interval=500ms", want: 500 * time.Millisecond},
		{name: "zero integer", query: "?heartbeat_interval=0", want: 0},
		{name: "zero duration", query: "?heartbeat_interval=0s", want: 0},
		{name: "negative integer", query: "?heartbeat_interval=-1", want: 0},
		{name: "negative duration", query: "?heartbeat_interval=-10s", want: 0},
		{name: "plus prefix rejected", query: "?heartbeat_interval=%2B1000", want: 0},
		{name: "max valid ms", query: "?heartbeat_interval=9223372036854", want: time.Duration(9223372036854) * time.Millisecond},
		{name: "overflow ms", query: "?heartbeat_interval=9223372036855", want: 0},
		{name: "huge integer", query: "?heartbeat_interval=99999999999999999999999", want: 0},
		{name: "invalid string", query: "?heartbeat_interval=abc", want: 0},
		{name: "empty value", query: "?heartbeat_interval=", want: 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			link := "tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443" + tc.query
			var out option.Outbound
			var err error
			require.NotPanics(t, func() {
				out, err = ParseSubscriptionLink(link)
			})
			require.NoError(t, err)
			opts, ok := out.Options.(*option.TUICOutboundOptions)
			require.True(t, ok)
			require.Equal(t, tc.want, opts.Heartbeat.Build())
		})
	}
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

	t.Run("VLESS h2 enables TLS", func(t *testing.T) {
		outbound, err := ParseSubscriptionLink("vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=h2&host=cdn.example.com&path=%2Fh2")
		require.NoError(t, err)
		opts := outbound.Options.(*option.VLESSOutboundOptions)
		require.NotNil(t, opts.TLS)
		require.True(t, opts.TLS.Enabled)
		require.Equal(t, "cdn.example.com", opts.TLS.ServerName)
		require.NotNil(t, opts.Transport)
		require.Equal(t, C.V2RayTransportTypeHTTP, opts.Transport.Type)
		require.Equal(t, []string{"cdn.example.com"}, []string(opts.Transport.HTTPOptions.Host))
		require.Equal(t, "/h2", opts.Transport.HTTPOptions.Path)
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

func TestParseSubscriptionLinkEmptyFingerprint(t *testing.T) {
	vmessJSON := `{"add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","tls":"tls","fp":""}`
	links := []struct {
		name string
		link string
	}{
		{"vless", "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&fp="},
		{"vmess-url", "vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&fp="},
		{"vmess-json", "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(vmessJSON))},
		{"trojan", "trojan://secret@example.com:443?fp="},
		{"anytls", "anytls://secret@example.com:443?fp="},
	}
	for _, tc := range links {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := ParseSubscriptionLink(tc.link)
			require.NoError(t, err)
			tlsOptions := outbound.Options.(option.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
			require.NotNil(t, tlsOptions)
			require.True(t, tlsOptions.Enabled)
			require.False(t, tlsOptions.UTLS.Enabled)
			require.Empty(t, tlsOptions.UTLS.Fingerprint)
		})
	}
}

func TestStringToTypeDurationDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input string
		want  time.Duration
	}{
		{input: "10s", want: 10 * time.Second},
		{input: "500ms", want: 500 * time.Millisecond},
		{input: "0", want: 0},
	} {
		t.Run(tc.input, func(t *testing.T) {
			t.Parallel()
			var got badoption.Duration
			require.NotPanics(t, func() {
				got = StringToType[badoption.Duration](tc.input)
			})
			require.Equal(t, tc.want, got.Build())
		})
	}
}

func TestParseShadowsocksLegacyBase64PreservesQuery(t *testing.T) {
	encoded := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pass@example.com:8388"))
	outbound, err := ParseSubscriptionLink("ss://" + encoded + "?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com&uot=1#legacy-ss")
	require.NoError(t, err)
	require.Equal(t, "legacy-ss", outbound.Tag)
	opts := outbound.Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, "example.com", opts.Server)
	require.Equal(t, uint16(8388), opts.ServerPort)
	require.Equal(t, "aes-128-gcm", opts.Method)
	require.Equal(t, "pass", opts.Password)
	require.Equal(t, "obfs-local", opts.Plugin)
	require.Equal(t, "obfs=http;obfs-host=cdn.example.com", opts.PluginOptions)
	require.NotNil(t, opts.UDPOverTCP)
	require.True(t, opts.UDPOverTCP.Enabled)
}

func TestParseVMessJSONMixedTypes(t *testing.T) {
	payload := `{"v":2,"ps":"Node: 123","add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"tls":true,"alpn":null}`
	outbound, err := ParseSubscriptionLink("vmess://" + base64.RawURLEncoding.EncodeToString([]byte(payload)))
	require.NoError(t, err)
	require.Equal(t, "Node: 123", outbound.Tag)
	opts := outbound.Options.(*option.VMessOutboundOptions)
	require.Equal(t, "example.com", opts.Server)
	require.Equal(t, uint16(443), opts.ServerPort)
	require.Equal(t, "11111111-1111-1111-1111-111111111111", opts.UUID)
	require.Equal(t, 0, opts.AlterId)
	require.NotNil(t, opts.TLS)
	require.True(t, opts.TLS.Enabled)
	require.Nil(t, opts.TLS.ALPN)
}
