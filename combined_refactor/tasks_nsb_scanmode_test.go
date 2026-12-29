package main

import (
	"testing"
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
