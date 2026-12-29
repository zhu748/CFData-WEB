package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestRunNSBDownloadSpeedExcludesHandshakeAndRejectsEmpty(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 2*1024*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow-header":
			time.Sleep(400 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/empty":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	speedKB, speedErr := runNSBDownloadSpeed(context.Background(), host, port, false, srv.URL+"/slow-header")
	if speedErr != "" {
		t.Fatalf("unexpected speed error: %s", speedErr)
	}
	// If the 400ms pre-header delay were included, 2MB / 0.4s ≈ 5120 KB/s.
	// Excluding header wait should yield a much higher local throughput.
	if speedKB < 10*1024 {
		t.Fatalf("expected handshake/TTFB to be excluded from timing, got %.2f KB/s", speedKB)
	}

	emptySpeed, emptyErr := runNSBDownloadSpeed(context.Background(), host, port, false, srv.URL+"/empty")
	if emptyErr != "0MB/s" || emptySpeed != 0 {
		t.Fatalf("expected (0, 0MB/s) for empty response, got (%.2f, %q)", emptySpeed, emptyErr)
	}
}

func TestNSBSpeedWorkersZeroMinDoesNotQualifyFailures(t *testing.T) {
	for _, bad := range []string{"测速失败", "测速失败（速率限制）", "0MB/s"} {
		if got := getNSBSpeedStatus(bad, 0); got != "unqualified" {
			t.Fatalf("getNSBSpeedStatus(%q, 0) = %q, want unqualified", bad, got)
		}
	}

	results := []iptestResult{
		{ipAddr: "1.1.1.1", port: 443},
		{ipAddr: "1.0.0.1", port: 443},
		{ipAddr: "104.16.0.1", port: 443},
	}
	canceled, rateLimited := runNSBSpeedWorkers(context.Background(), results, 1, 5, 0, nil, nil, func(ctx context.Context, idx int) (float64, string) {
		switch idx {
		case 0:
			return 0, "测速失败"
		case 1:
			return 0, "0MB/s"
		default:
			return 128, ""
		}
	})
	if canceled || rateLimited {
		t.Fatalf("unexpected flags: canceled=%v rateLimited=%v", canceled, rateLimited)
	}
	if got := countNSBQualified(results); got != 1 {
		t.Fatalf("expected 1 qualified result with speedMin=0, got %d (results=%+v)", got, results)
	}
	if results[0].speedQualified || results[1].speedQualified || !results[2].speedQualified {
		t.Fatalf("unexpected speedQualified flags: %v, %v, %v", results[0].speedQualified, results[1].speedQualified, results[2].speedQualified)
	}
}

func TestNSBSpeedWorkersRateLimitCircuitBreaker(t *testing.T) {
	results := make([]iptestResult, 10)
	for i := range results {
		results[i] = iptestResult{ipAddr: "104.16.0." + strconv.Itoa(i+1), port: 443}
	}
	attempts := 0
	canceled, rateLimited := runNSBSpeedWorkers(context.Background(), results, 1, 5, 0.1, nil, nil, func(ctx context.Context, idx int) (float64, string) {
		attempts++
		return 0, formatSpeedHTTPFailure(http.StatusTooManyRequests)
	})
	if canceled || !rateLimited {
		t.Fatalf("expected canceled=false rateLimited=true, got canceled=%v rateLimited=%v", canceled, rateLimited)
	}
	if attempts != 3 {
		t.Fatalf("expected circuit breaker after 3 consecutive 429s, got %d attempts", attempts)
	}
	if results[0].speedText != "测速失败（速率限制）" {
		t.Fatalf("expected rate-limit label to be preserved, got %q", results[0].speedText)
	}
}

func TestNSBMessageToResultParsesLatencyAndSorts(t *testing.T) {
	rows := []nsbScanMessage{
		{IP: "1.1.1.1", Port: "443", Latency: "120ms", LossRate: "0%"},
		{IP: "1.1.1.2", Port: "443", Latency: "10ms", LossRate: "33%"},
		{IP: "1.1.1.3", Port: "443", Latency: "50ms", LossRate: "0%"},
		{IP: "1.1.1.4", Port: "443", Latency: "20ms", LossRate: "0%"},
	}
	results := make([]iptestResult, 0, len(rows))
	for _, row := range rows {
		res, ok := nsbMessageToResult(row)
		if !ok {
			t.Fatalf("failed to convert row: %+v", row)
		}
		results = append(results, res)
	}
	sortNSBResults(results, 0)
	want := []string{"1.1.1.4", "1.1.1.3", "1.1.1.1", "1.1.1.2"}
	for i, ip := range want {
		if results[i].ipAddr != ip {
			t.Fatalf("index %d: got %s, want %s (all=%+v)", i, results[i].ipAddr, ip, results)
		}
	}
}

func TestRunOfficialSpeedTestsCoreSkipsTrailingPause(t *testing.T) {
	payload := bytes.Repeat([]byte("b"), 256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	results := []TestResult{{IP: host}, {IP: host}}
	start := time.Now()
	_, qualified := runOfficialSpeedTestsCore(context.Background(), results, port, 1, 0.01, srv.URL, nil, nil)
	elapsed := time.Since(start)
	if len(qualified) != 1 {
		t.Fatalf("expected 1 qualified result, got %d", len(qualified))
	}
	if elapsed >= time.Second {
		t.Fatalf("expected trailing 1.2s pause to be skipped, elapsed=%v", elapsed)
	}
}
