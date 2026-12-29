package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 域名条目固定按 HTTP 探测 /cdn-cgi/trace，不受 TCPing/HTTPing 选项影响，CSV「扫描方式」列应标记实际测量方式。
func TestNSBResultScanModeLabel(t *testing.T) {
	domainRes := iptestResult{ipAddr: "www.wto.org", originalInput: "www.wto.org", port: 443, latency: "68ms"}
	ipv4Res := iptestResult{ipAddr: "104.18.32.213", originalInput: "104.18.32.213", port: 443, latency: "9ms"}
	ipv6Res := iptestResult{ipAddr: "2606:4700::6810:20d5", originalInput: "2606:4700::6810:20d5", port: 443, latency: "12ms"}
	cidrRes := iptestResult{ipAddr: "172.64.150.1", originalInput: "172.64.150.0/24", port: 443, latency: "20ms"}

	for _, mode := range []string{scanModeTCPing, scanModeHTTPing} {
		if got := nsbResultScanModeLabel(domainRes, mode); got != "HTTPing" {
			t.Fatalf("domain row with mode %q should be labelled HTTPing, got %q", mode, got)
		}
		want := "TCPing"
		if mode == scanModeHTTPing {
			want = "HTTPing"
		}
		for _, res := range []iptestResult{ipv4Res, ipv6Res, cidrRes} {
			if got := nsbResultScanModeLabel(res, mode); got != want {
				t.Fatalf("ip row %s with mode %q should be labelled %q, got %q", res.ipAddr, mode, want, got)
			}
		}
	}

	for _, compact := range []bool{true, false} {
		for _, mode := range []string{scanModeTCPing, scanModeHTTPing} {
			row := nsbCSVRow(domainRes, false, compact, mode)
			if row[4] != "HTTPing" {
				t.Fatalf("compact=%v mode=%q: domain CSV row scan-mode column = %q, want HTTPing", compact, mode, row[4])
			}
			row = nsbCSVRow(ipv4Res, false, compact, mode)
			want := "TCPing"
			if mode == scanModeHTTPing {
				want = "HTTPing"
			}
			if row[4] != want {
				t.Fatalf("compact=%v mode=%q: ip CSV row scan-mode column = %q, want %q", compact, mode, row[4], want)
			}
			headers := nsbCSVHeaders(compact, mode)
			if headers[4] != "扫描方式" {
				t.Fatalf("compact=%v: header column 5 = %q, want 扫描方式", compact, headers[4])
			}
		}
	}
}

// 阶段一（建连取参数）重试次数与 BestCF 一致：前 3 次建连失败、第 4 次成功也应判为可用。
func TestScanNSBEntryDomainWarmupRetries(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 前 3 个请求直接掐断连接，模拟建连失败；之后正常返回 trace
		if hits.Add(1) <= 3 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=retry.example.com\nip=1.2.3.4\ncolo=HKG\nloc=CN\n"))
	}))
	defer srv.Close()

	res, failure := scanNSBEntryDomainWithClient(context.Background(), "retry.example.com", 443, "https", func(_ int64) string {
		return srv.URL
	}, srv.Client(), 0, "", 0, "")
	if failure != nil || res == nil {
		t.Fatalf("expected success after 3 failed warm-ups, res=%+v failure=%+v", res, failure)
	}
	// 3 次失败 + 1 次成功预热 + 3 次测量
	if got := hits.Load(); got != 7 {
		t.Fatalf("hits = %d, want 7 (3 failed + 1 warmup + 3 measure)", got)
	}
	if domainTraceWarmupAttempts != 4 {
		t.Fatalf("domainTraceWarmupAttempts = %d, want 4 (BestCF parity)", domainTraceWarmupAttempts)
	}
	// 全部 4 次均失败时报告域名请求失败
	allFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer allFail.Close()
	var failHits atomic.Int32
	allFail.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failHits.Add(1)
		hj, _ := w.(http.Hijacker)
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	})
	_, failure = scanNSBEntryDomainWithClient(context.Background(), "dead.example.com", 443, "https", func(_ int64) string {
		return allFail.URL
	}, allFail.Client(), 0, "", 0, "")
	if failure == nil || failure.reason != "域名请求失败" {
		t.Fatalf("expected 域名请求失败 after exhausting warm-ups, got %+v", failure)
	}
	if got := failHits.Load(); got != domainTraceWarmupAttempts {
		t.Fatalf("warm-up attempts = %d, want %d", got, domainTraceWarmupAttempts)
	}
}

func TestNSBEntryTimeoutBudget(t *testing.T) {
	if got := nsbEntryTimeout(false, 0); got != 10*time.Second {
		t.Fatalf("ip entry budget = %v, want 10s", got)
	}
	// delay=0: 4×3s + 3×3s + 2s = 23s
	if got := nsbEntryTimeout(true, 0); got != 23*time.Second {
		t.Fatalf("domain entry budget (delay=0) = %v, want 23s", got)
	}
	// delay=100ms: warmup=max(300ms,1.5s)=1.5s, measure=max(100ms,0.5s)=0.5s -> 4×1.5+3×0.5+2 = 9.5s
	if got := nsbEntryTimeout(true, 100); got != 9*time.Second+500*time.Millisecond {
		t.Fatalf("domain entry budget (delay=100) = %v, want 9.5s", got)
	}
	// delay=3000ms: warmup=min(9s,5s)=5s, measure=3s -> 4×5+3×3+2 = 31s
	if got := nsbEntryTimeout(true, 3000); got != 31*time.Second {
		t.Fatalf("domain entry budget (delay=3000) = %v, want 31s", got)
	}
	warmup, measure := domainTraceTimeouts(0)
	if warmup != 3*time.Second || measure != 3*time.Second {
		t.Fatalf("default timeouts = %v/%v, want 3s/3s", warmup, measure)
	}
}

func TestRewriteDebugFlagArgs(t *testing.T) {
	got := rewriteDebugFlagArgs([]string{"cfdata", "-cli", "-mode=nsb", "-debug", "all", "-skipgeo", "-out", "x"})
	want := []string{"cfdata", "-cli", "-mode=nsb", "-debug=all", "-skipgeo", "-out", "x"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("rewriteDebugFlagArgs = %v, want %v", got, want)
	}
	// 已是 = 写法时保持不变
	got = rewriteDebugFlagArgs([]string{"cfdata", "-debug=all", "-out", "x"})
	if len(got) != 4 || got[1] != "-debug=all" {
		t.Fatalf("explicit -debug=all should be untouched: %v", got)
	}
	// 等级关键字不区分大小写
	got = rewriteDebugFlagArgs([]string{"cfdata", "-debug", "Error", "-skipgeo"})
	if got[1] != "-debug=error" || got[2] != "-skipgeo" {
		t.Fatalf("level keyword should be folded case-insensitively: %v", got)
	}
	// 后面不是等级值（如另一个标志）时不改写
	got = rewriteDebugFlagArgs([]string{"cfdata", "-debug", "-skipgeo"})
	if got[1] != "-debug" || got[2] != "-skipgeo" {
		t.Fatalf("flag after -debug must not be folded: %v", got)
	}
	got = rewriteDebugFlagArgs([]string{"cfdata", "-debug"})
	if len(got) != 2 {
		t.Fatalf("trailing -debug must stay: %v", got)
	}
}

func TestNormalizeNSBTraceHost(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"speed.cloudflare.com", "speed.cloudflare.com"},
		{"  Node.Example.COM  ", "node.example.com"},
		{"https://node.example.com", "node.example.com"},
		{"https://node.example.com/cdn-cgi/trace?x=1", "node.example.com"},
		{"node.example.com/", "node.example.com"},
		{"node.example.com.", "node.example.com"},
		{"nohost", ""},
		{"http://", ""},
		{"bad host.example.com", ""},
		{"bad_host.example.com", ""},
		{"2606:4700::6810", ""},
	}
	for _, tc := range cases {
		if got := normalizeNSBTraceHost(tc.in); got != tc.want {
			t.Fatalf("normalizeNSBTraceHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNSBTraceTarget(t *testing.T) {
	url, sni := nsbTraceTarget("https://", "")
	if url != "https://"+requestURL || sni != "speed.cloudflare.com" {
		t.Fatalf("default target = %q %q", url, sni)
	}
	url, sni = nsbTraceTarget("https://", "node.example.com")
	if url != "https://node.example.com/cdn-cgi/trace" || sni != "node.example.com" {
		t.Fatalf("custom target = %q %q", url, sni)
	}
	url, sni = nsbTraceTarget("http://", "!!!bad!!!")
	if url != "http://"+requestURL || sni != "speed.cloudflare.com" {
		t.Fatalf("invalid host should fall back to default, got %q %q", url, sni)
	}
}

// 自定义探测域名时，HTTPing 应以该域名作为 Host 发起 /cdn-cgi/trace（与节点路径一致）。
func TestScanNSBEntryHTTPWithTraceHost(t *testing.T) {
	var gotHost, gotPath atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotHost.Load() == nil {
			gotHost.Store(r.Host)
			gotPath.Store(r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fl=we\nh=node.example.com\nip=1.2.3.4\ncolo=HKG\nloc=CN\nvisit_scheme=http\n"))
	}))
	defer srv.Close()

	addr := srv.Listener.Addr().(*net.TCPAddr)
	item := fmt.Sprintf("%s %d", addr.IP.String(), addr.Port)
	res, failure := scanNSBEntryHTTP(context.Background(), item, 80, false, 0, "", 1, "node.example.com")
	if failure != nil || res == nil {
		t.Fatalf("expected success, res=%+v failure=%+v", res, failure)
	}
	if gotHost.Load() != "node.example.com" {
		t.Fatalf("request Host = %v, want node.example.com", gotHost.Load())
	}
	if gotPath.Load() != "/cdn-cgi/trace" {
		t.Fatalf("request path = %v, want /cdn-cgi/trace", gotPath.Load())
	}
	if res.dataCenter != "HKG" || res.outboundIP != "1.2.3.4" {
		t.Fatalf("unexpected trace metadata: %+v", res)
	}

	// 默认（未设置探测域名）时 Host 应为 speed.cloudflare.com
	var defaultHost atomic.Value
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if defaultHost.Load() == nil {
			defaultHost.Store(r.Host)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=speed.cloudflare.com\nip=1.2.3.4\ncolo=HKG\nloc=CN\n"))
	}))
	defer srv2.Close()
	addr2 := srv2.Listener.Addr().(*net.TCPAddr)
	item2 := fmt.Sprintf("%s %d", addr2.IP.String(), addr2.Port)
	res2, failure2 := scanNSBEntryHTTP(context.Background(), item2, 80, false, 0, "", 1, "")
	if failure2 != nil || res2 == nil {
		t.Fatalf("expected default-path success, res=%+v failure=%+v", res2, failure2)
	}
	if defaultHost.Load() != "speed.cloudflare.com" {
		t.Fatalf("default request Host = %v", defaultHost.Load())
	}
}

// TCPing 模式同样应按自定义探测域名取 trace 元数据。
func TestScanNSBEntryTCPingWithTraceHost(t *testing.T) {
	var gotHost atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotHost.Load() == nil {
			gotHost.Store(r.Host)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=node.example.com\nip=1.2.3.4\ncolo=HKG\nloc=CN\n"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	res, failure := scanNSBEntry(context.Background(), fmt.Sprintf("%s %d", addr.IP.String(), addr.Port), 80, false, 0, "", 1, "node.example.com")
	if failure != nil || res == nil {
		t.Fatalf("expected success, res=%+v failure=%+v", res, failure)
	}
	if gotHost.Load() != "node.example.com" {
		t.Fatalf("request Host = %v, want node.example.com", gotHost.Load())
	}
}

// 优选域名 + 节点 SNI 覆盖：Host/SNI 应改为节点域名，trace 的 h 也按节点域名校验。
// 对应客户端用法：address=优选域名 + host/SNI=节点域名。
func TestScanNSBEntryDomainWithNodeSNI(t *testing.T) {
	var gotHost atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotHost.Load() == nil {
			gotHost.Store(r.Host)
		}
		// trace 的 h 回显实际收到的 Host 头
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=" + r.Host + "\nip=1.2.3.4\ncolo=HKG\nloc=CN\n"))
	}))
	defer srv.Close()

	// hostHeader=node.example.com：请求 Host 应为节点域名而非优选域名
	res, failure := scanNSBEntryDomainWithClient(context.Background(), "cf.090227.xyz", 443, "https", func(_ int64) string {
		return srv.URL
	}, srv.Client(), 0, "", 0, "node.example.com")
	if failure != nil || res == nil {
		t.Fatalf("expected success with node SNI override, res=%+v failure=%+v", res, failure)
	}
	if gotHost.Load() != "node.example.com" {
		t.Fatalf("request Host = %v, want node.example.com (优选域名只作 address)", gotHost.Load())
	}
	if res.ipAddr != "cf.090227.xyz" || res.originalInput != "cf.090227.xyz" {
		t.Fatalf("result should keep the 优选域名 as target: %+v", res)
	}
	if res.dataCenter != "HKG" {
		t.Fatalf("unexpected trace metadata: %+v", res)
	}

	// hostHeader 为空时保持旧行为：Host 来自 URL（优选域名自身）
	var defaultHost atomic.Value
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if defaultHost.Load() == nil {
			defaultHost.Store(r.Host)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=cf.090227.xyz\nip=1.2.3.4\ncolo=HKG\nloc=CN\n"))
	}))
	defer srv2.Close()
	res2, failure2 := scanNSBEntryDomainWithClient(context.Background(), "cf.090227.xyz", 443, "https", func(_ int64) string {
		return srv2.URL
	}, srv2.Client(), 0, "", 0, "")
	if failure2 != nil || res2 == nil {
		t.Fatalf("expected default-path success, res=%+v failure=%+v", res2, failure2)
	}
	if defaultHost.Load() == "node.example.com" {
		t.Fatalf("default probe Host should be the 优选域名 itself, got %v", defaultHost.Load())
	}
}
