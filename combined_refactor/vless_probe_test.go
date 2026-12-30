package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xrayws "github.com/xtls/xray-core/transport/internet/websocket"
)

func syntheticMLKEMEncryption(t *testing.T) string {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("GenerateKey768: %v", err)
	}
	ek := dk.EncapsulationKey().Bytes()
	if len(ek) != 1184 {
		t.Fatalf("unexpected encapsulation key size: %d", len(ek))
	}
	return "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(ek)
}

func TestParseVLessNodeURI_WSECHEarlyData(t *testing.T) {
	rawPath := "/video/abc123?ed=2560"
	rawECH := "cloudflare-ech.com+https://dns.alidns.com/dns-query"
	q := url.Values{}
	q.Set("path", rawPath)
	q.Set("security", "tls")
	q.Set("encryption", "none")
	q.Set("insecure", "0")
	q.Set("host", "node.example.com")
	q.Set("fp", "firefox")
	q.Set("ech", rawECH)
	q.Set("type", "ws")
	q.Set("allowInsecure", "0")
	q.Set("sni", "node.example.com")
	q.Set("flow", "xtls-rprx-vision") // stray vision on ws+none should be stripped
	rawURI := "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?" + q.Encode() + "#test-ws"

	node, err := parseVLessNodeURI(rawURI)
	if err != nil {
		t.Fatalf("parseVLessNodeURI(ws) error: %v", err)
	}
	if node.Network != "ws" || node.Security != "tls" || node.Path != rawPath {
		t.Fatalf("unexpected ws parsed fields: %+v", node)
	}
	if node.ECH != rawECH || node.Fingerprint != "firefox" || node.Flow != "" {
		t.Fatalf("unexpected ech/fp/flow: ech=%q fp=%q flow=%q", node.ECH, node.Fingerprint, node.Flow)
	}
	if strings.Contains(node.summary(), node.UUID) {
		t.Fatalf("summary leaked UUID: %s", node.summary())
	}

	cfg, err := buildVLessXrayCoreConfig(node, "198.51.100.1", 8443, true)
	if err != nil {
		t.Fatalf("buildVLessXrayCoreConfig(ws) error: %v", err)
	}
	if len(cfg.Outbound) != 2 || cfg.Outbound[1].Tag != "fragment" {
		t.Fatalf("expected fragment outbound attached, got %d outbounds", len(cfg.Outbound))
	}
	senderMsg, err := cfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatalf("decode sender settings: %v", err)
	}
	sender := senderMsg.(*proxyman.SenderConfig)
	if sender.StreamSettings.SocketSettings == nil || sender.StreamSettings.SocketSettings.DialerProxy != "fragment" {
		t.Fatalf("expected dialerProxy=fragment, got %+v", sender.StreamSettings.SocketSettings)
	}
	wsMsg, err := sender.StreamSettings.TransportSettings[0].Settings.GetInstance()
	if err != nil {
		t.Fatalf("decode ws settings: %v", err)
	}
	wsCfg := wsMsg.(*xrayws.Config)
	if wsCfg.Ed != 2560 || wsCfg.Path != "/video/abc123" || wsCfg.Host != "node.example.com" {
		t.Fatalf("unexpected ws protobuf config: %+v", wsCfg)
	}
	fragMsg, err := cfg.Outbound[1].ProxySettings.GetInstance()
	if err != nil {
		t.Fatalf("decode freedom settings: %v", err)
	}
	fragCfg := fragMsg.(*freedom.Config)
	if fragCfg.Fragment == nil || fragCfg.Fragment.PacketsFrom != 0 || fragCfg.Fragment.PacketsTo != 1 {
		t.Fatalf("unexpected fragment config: %+v", fragCfg.Fragment)
	}

	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New(ws+fragment) failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("inst.Start(ws+fragment) failed: %v", err)
	}
	_ = inst.Close()
}

func TestParseVLessNodeURI_UnencodedPlusInECH(t *testing.T) {
	rawURI := "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?type=ws&security=tls&sni=node.example.com&ech=cloudflare-ech.com+https://dns.alidns.com/dns-query"
	node, err := parseVLessNodeURI(rawURI)
	if err != nil {
		t.Fatalf("parseVLessNodeURI failed: %v", err)
	}
	want := "cloudflare-ech.com+https://dns.alidns.com/dns-query"
	if node.ECH != want {
		t.Fatalf("ECH = %q, want %q", node.ECH, want)
	}
}

func TestParseVLessNodeURI_XHTTPPQEncryptionVision(t *testing.T) {
	enc := syntheticMLKEMEncryption(t)
	paddedEnc := strings.Replace(enc, ".0rtt.", ".0rtt.100-111-1111.", 1)
	extraJSON, _ := json.Marshal(map[string]any{
		"headers":       map[string]string{"Host": "ignored.example.com", "X-Test": "1"},
		"xPaddingBytes": "100-200",
		"xmux":          map[string]any{"maxConcurrency": "1-2", "hKeepAlivePeriod": 30},
	})
	q := url.Values{}
	q.Set("mode", "auto")
	q.Set("path", "demo-path-vx") // intentionally missing leading slash
	q.Set("security", "tls")
	q.Set("encryption", paddedEnc)
	q.Set("insecure", "0")
	q.Set("host", "xhttp.example.com")
	q.Set("fp", "chrome")
	q.Set("type", "xhttp")
	q.Set("allowInsecure", "0")
	q.Set("flow", "xtls-rprx-vision")
	q.Set("sni", "xhttp.example.com")
	q.Set("extra", string(extraJSON))
	rawURI := "vless://00000000-0000-4000-8000-000000000002@pref.example.com:443?" + q.Encode() + "#test-xhttp"

	node, err := parseVLessNodeURI(rawURI)
	if err != nil {
		t.Fatalf("parseVLessNodeURI(xhttp) error: %v", err)
	}
	if node.Network != "xhttp" || node.Mode != "auto" || node.Path != "/demo-path-vx" {
		t.Fatalf("unexpected xhttp parsed fields: net=%q mode=%q path=%q", node.Network, node.Mode, node.Path)
	}
	if node.Flow != "xtls-rprx-vision" || node.Encryption != paddedEnc {
		t.Fatalf("expected flow and pq encryption preserved")
	}
	summary := node.summary()
	if strings.Contains(summary, node.UUID) || strings.Contains(summary, enc[len("mlkem768x25519plus.native.0rtt."):]) {
		t.Fatalf("summary leaked secrets: %s", summary)
	}

	cfg, err := buildVLessXrayCoreConfig(node, "203.0.113.10", 443, false)
	if err != nil {
		t.Fatalf("buildVLessXrayCoreConfig(xhttp) error: %v", err)
	}
	if len(cfg.Outbound) != 1 {
		t.Fatalf("expected single outbound without fragment, got %d", len(cfg.Outbound))
	}
	proxyMsg, err := cfg.Outbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatalf("decode vless outbound: %v", err)
	}
	acctMsg, err := proxyMsg.(*vlessoutbound.Config).Vnext.User.Account.GetInstance()
	if err != nil {
		t.Fatalf("decode vless account: %v", err)
	}
	acct := acctMsg.(*vless.Account)
	if acct.XorMode != 0 || acct.Seconds != 1 || acct.Padding != "100-111-1111" || acct.Encryption != enc[len("mlkem768x25519plus.native.0rtt."):] {
		t.Fatalf("unexpected PQ account fields: xor=%d sec=%d pad=%q keyLen=%d", acct.XorMode, acct.Seconds, acct.Padding, len(acct.Encryption))
	}
	senderMsg, _ := cfg.Outbound[0].SenderSettings.GetInstance()
	xhttpMsg, err := senderMsg.(*proxyman.SenderConfig).StreamSettings.TransportSettings[0].Settings.GetInstance()
	if err != nil {
		t.Fatalf("decode xhttp settings: %v", err)
	}
	xhttpCfg := xhttpMsg.(*splithttp.Config)
	if xhttpCfg.Host != "xhttp.example.com" || xhttpCfg.Headers["X-Test"] != "1" || xhttpCfg.XPaddingBytes.GetFrom() != 100 || xhttpCfg.XPaddingBytes.GetTo() != 200 || xhttpCfg.Xmux.MaxConcurrency.GetTo() != 2 {
		t.Fatalf("unexpected splithttp config: %+v", xhttpCfg)
	}

	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New(xhttp) failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("inst.Start(xhttp) failed: %v", err)
	}
	_ = inst.Close()
}

func TestParseVLessNodeURI_RejectsMalformedPQEncryption(t *testing.T) {
	validEnc := syntheticMLKEMEncryption(t)
	for _, enc := range []string{
		"mlkem768x25519plus.native.0rtt.",
		"mlkem768x25519plus.native.0rtt.abc",
		"mlkem768x25519plus.native.0rtt.not-a-valid-key-length-value",
		validEnc + ".pad",
		"unknown-enc",
	} {
		q := url.Values{}
		q.Set("type", "ws")
		q.Set("security", "tls")
		q.Set("encryption", enc)
		rawURI := "vless://00000000-0000-4000-8000-000000000003@example.com:443?" + q.Encode()
		if _, err := parseVLessNodeURI(rawURI); err == nil {
			t.Fatalf("expected error for malformed encryption %q", enc)
		}
	}
}

func TestProbeVLessRealDelay_RefusedCleanly(t *testing.T) {
	node, err := parseVLessNodeURI("vless://00000000-0000-4000-8000-000000000004@127.0.0.1:1?type=ws&security=none&path=/ws&encryption=none")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	testURL, destPort, err := validateRealDelayURL("https://www.gstatic.com/generate_204")
	if err != nil {
		t.Fatalf("validateRealDelayURL failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := probeVLessRealDelay(ctx, node, "127.0.0.1", 1, testURL, destPort, 2*time.Second, 1, false)
	if res.Ms != -1 || res.Text != "-1" || res.ErrorText == "" {
		t.Fatalf("expected clean -1 failure, got %+v", res)
	}
	if strings.Contains(res.ErrorText, "not registered") {
		t.Fatalf("xray-core missing registration: %+v", res)
	}
	if res.ErrorText != "连接被拒" && res.ErrorText != "超时" && res.ErrorText != "WS握手失败" {
		t.Fatalf("unexpected error classification for closed port: %+v", res)
	}
}

func mockWSVLESSHandler(t *testing.T) http.Handler {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("ws upgrade failed: %v", err)
			return
		}
		defer conn.Close()
		_, frame, err := conn.ReadMessage()
		if err != nil || len(frame) < 22 {
			t.Errorf("short/failed VLESS frame len=%d err=%v", len(frame), err)
			return
		}
		// VLESS v0 header: [ver(1)][uuid(16)][addonsLen(1)][addons][cmd(1)][port(2)][addrType(1)][addr...]
		addonsLen := int(frame[17])
		pos := 18 + addonsLen + 1 + 2 // skip cmd + port
		addrType := frame[pos]
		pos++
		switch addrType {
		case 1:
			pos += 4
		case 2:
			pos += 1 + int(frame[pos])
		case 3:
			pos += 16
		}
		var reqBuf bytes.Buffer
		if pos < len(frame) {
			reqBuf.Write(frame[pos:])
		}
		for !bytes.Contains(reqBuf.Bytes(), []byte("\r\n\r\n")) {
			_, more, rErr := conn.ReadMessage()
			if rErr != nil {
				t.Errorf("read HTTP payload failed: %v", rErr)
				return
			}
			reqBuf.Write(more)
		}
		req, err := http.ReadRequest(bufio.NewReader(&reqBuf))
		if err != nil || req.URL.Path != "/generate_204" {
			t.Errorf("unexpected HTTP request err=%v req=%v", err, req)
			return
		}
		// Reply VLESS header [0, 0] + HTTP 204 No Content
		if err := conn.WriteMessage(websocket.BinaryMessage, []byte("\x00\x00HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")); err != nil {
			t.Errorf("write 204 failed: %v", err)
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})
}

func TestProbeVLessRealDelay_LoopbackWSVLESS204(t *testing.T) {
	server := httptest.NewServer(mockWSVLESSHandler(t))
	defer server.Close()

	srvURL, _ := url.Parse(server.URL)
	node, err := parseVLessNodeURI("vless://00000000-0000-4000-8000-000000000005@" + srvURL.Hostname() + ":" + srvURL.Port() + "?type=ws&security=none&path=/ws&encryption=none")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	testURL, destPort, err := validateRealDelayURL("http://example.invalid/generate_204")
	if err != nil {
		t.Fatalf("validateRealDelayURL failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := probeVLessRealDelay(ctx, node, srvURL.Hostname(), node.Port, testURL, destPort, 3*time.Second, 1, false)
	if res.Ms <= 0 || res.Success != 1 || res.ErrorText != "" {
		t.Fatalf("expected loopback VLESS WS 204 success, got %+v", res)
	}
}

func TestProbeVLessRealDelay_LoopbackTLSFragment204(t *testing.T) {
	server := httptest.NewTLSServer(mockWSVLESSHandler(t))
	defer server.Close()

	srvURL, _ := url.Parse(server.URL)
	node, err := parseVLessNodeURI("vless://00000000-0000-4000-8000-000000000007@" + srvURL.Hostname() + ":" + srvURL.Port() + "?type=ws&security=tls&allowInsecure=1&path=/ws&encryption=none")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	testURL, destPort, err := validateRealDelayURL("http://example.invalid/generate_204")
	if err != nil {
		t.Fatalf("validateRealDelayURL failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res := probeVLessRealDelay(ctx, node, srvURL.Hostname(), node.Port, testURL, destPort, 4*time.Second, 1, true)
	if res.Ms <= 0 || res.Success != 1 || res.ErrorText != "" {
		t.Fatalf("expected loopback TLS+Fragment VLESS WS 204 success, got %+v", res)
	}
}

func TestSortByRealDelay(t *testing.T) {
	nsb := []iptestResult{
		{ipAddr: "fail", realDelayMs: -1, realDelayTested: true},
		{ipAddr: "slow", realDelayMs: 900, realDelayTested: true, realDelaySuccess: 1},
		{ipAddr: "fast", realDelayMs: 250, realDelayTested: true, realDelaySuccess: 2},
		{ipAddr: "untested", realDelayMs: 0, realDelayTested: false},
	}
	sortNSBByRealDelay(nsb)
	if nsb[0].ipAddr != "fast" || nsb[1].ipAddr != "slow" || nsb[2].ipAddr != "untested" || nsb[3].ipAddr != "fail" {
		t.Fatalf("unexpected nsb sort order: %+v", nsb)
	}

	speedMixed := []iptestResult{
		{ipAddr: "failed-fast-dl", realDelayMs: -1, realDelayTested: true, speedTested: true, speedQualified: true, downloadSpeed: 50000},
		{ipAddr: "ok-slower-dl", realDelayMs: 220, realDelayTested: true, speedTested: true, speedQualified: true, downloadSpeed: 10000},
		{ipAddr: "untested-fast-dl", realDelayMs: 0, realDelayTested: false, speedTested: true, speedQualified: true, downloadSpeed: 90000},
	}
	sortNSBResults(speedMixed, 1)
	if speedMixed[0].ipAddr != "ok-slower-dl" || speedMixed[1].ipAddr != "untested-fast-dl" || speedMixed[2].ipAddr != "failed-fast-dl" {
		t.Fatalf("sortNSBResults failed to prioritize realDelay over speed: %+v", speedMixed)
	}

	off := []TestResult{
		{IP: "fail", RealDelayMs: -1, RealDelay: "-1"},
		{IP: "untested", RealDelayMs: 0, RealDelay: ""},
		{IP: "slow", RealDelayMs: 800, RealDelay: "800ms"},
		{IP: "fast", RealDelayMs: 180, RealDelay: "180ms"},
	}
	sortOfficialByRealDelay(off)
	if off[0].IP != "fast" || off[1].IP != "slow" || off[2].IP != "untested" || off[3].IP != "fail" {
		t.Fatalf("unexpected official sort order: %+v", off)
	}
}

func TestRunNSBRealDelayBatch_FilterKeepsUntested(t *testing.T) {
	session := &appSession{emit: func(string, interface{}) {}}
	results := []iptestResult{
		{ipAddr: "127.0.0.1", port: 1},
		{ipAddr: "127.0.0.2", port: 1},
	}
	opts := vlessRealDelayOptions{
		URI:       "vless://00000000-0000-4000-8000-000000000006@127.0.0.1:1?type=ws&security=none&path=/ws&encryption=none",
		TestURL:   "http://example.invalid/generate_204",
		TimeoutMs: 1000,
		Threads:   1,
		Attempts:  1,
		Limit:     1,
		Filter:    true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, _ := runNSBRealDelayBatch(ctx, session, results, opts, true)
	if len(out) != 1 || out[0].ipAddr != "127.0.0.2" || out[0].realDelayTested {
		t.Fatalf("expected only untested row preserved, got %+v", out)
	}
}

func TestCLIRealDelayOptionsAndOfficialExport(t *testing.T) {
	cfg := &cliConfig{}
	if opts, err := cfg.realDelayOptions(); err != nil || opts != nil {
		t.Fatalf("expected nil opts for empty URI, got opts=%+v err=%v", opts, err)
	}
	cfg.vlessURI = "not-a-vless-uri"
	if _, err := cfg.realDelayOptions(); err == nil {
		t.Fatalf("expected error for invalid -vlessuri")
	}
	cfg.vlessURI = "vless://00000000-0000-4000-8000-000000000008@example.com:443?type=ws&security=tls&sni=example.com"
	cfg.realDelayURL = "https://www.gstatic.com/generate_204"
	cfg.realDelayTimeout = 3500
	cfg.realDelayThreads = 4
	cfg.realDelayAttempts = 2
	cfg.realDelayLimit = 10
	cfg.realDelayFilter = true
	cfg.realDelayFragment = true
	opts, err := cfg.realDelayOptions()
	if err != nil || opts == nil || !opts.Fragment || !opts.Filter || opts.Threads != 4 {
		t.Fatalf("unexpected cli realDelayOptions: opts=%+v err=%v", opts, err)
	}

	foundField := false
	for _, f := range cliResultFields {
		if f.Key == "realDelay" && f.Label == "真连接延迟" {
			foundField = true
			break
		}
	}
	if !foundField {
		t.Fatalf("cliResultFields missing realDelay")
	}

	rows := officialResultRows(
		[]ScanResult{
			{IP: "198.51.100.1", Port: 443, DataCenter: "SJC"},
			{IP: "198.51.100.2", Port: 443, DataCenter: "SJC"},
			{IP: "198.51.100.3", Port: 443, DataCenter: "SJC"},
		},
		[]TestResult{
			{IP: "198.51.100.1", Port: 443, AvgLatency: 30 * time.Millisecond, Speed: "50.00 MB/s", RealDelay: "-1"},
			{IP: "198.51.100.2", Port: 443, AvgLatency: 90 * time.Millisecond, Speed: "10.00 MB/s", RealDelay: "210ms (2/2)"},
			{IP: "198.51.100.3", Port: 443, AvgLatency: 60 * time.Millisecond, Speed: "20.00 MB/s", RealDelay: ""},
		},
		scanModeTCPing,
	)
	if len(rows) != 3 || rows[0]["ip"] != "198.51.100.2" || rows[1]["ip"] != "198.51.100.3" || rows[2]["ip"] != "198.51.100.1" {
		t.Fatalf("unexpected officialResultRows realDelay sort: %+v", rows)
	}
}
