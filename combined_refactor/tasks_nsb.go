package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type nsbFailureRecord struct {
	index  int
	ipAddr string
	port   string
	phase  string
	reason string
	detail string
}

func resolveHostToIPs(ctx context.Context, host string, maxIPs int) ([]string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{addr.String()}, nil
	}
	if customResolver != nil && customDNSForced {
		ips, err := customResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("域名解析失败 %s: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("域名 %s 未解析到任何 IP 地址", host)
		}
		limit := len(ips)
		if maxIPs > 0 && limit > maxIPs {
			limit = maxIPs
		}
		result := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			result = append(result, ips[i].String())
		}
		return result, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err == nil && len(ips) > 0 {
		limit := len(ips)
		if maxIPs > 0 && limit > maxIPs {
			limit = maxIPs
		}
		result := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			result = append(result, ips[i].String())
		}
		return result, nil
	}
	if customResolver == nil {
		if err != nil {
			return nil, fmt.Errorf("域名解析失败 %s: %w", host, err)
		}
		return nil, fmt.Errorf("域名 %s 未解析到任何 IP 地址", host)
	}
	ips, fallbackErr := customResolver.LookupIP(ctx, "ip", host)
	if fallbackErr != nil {
		if err != nil {
			return nil, fmt.Errorf("域名解析失败 %s: %w", host, err)
		}
		return nil, fmt.Errorf("域名解析失败 %s: %w", host, fallbackErr)
	}
	if len(ips) == 0 {
		if err != nil {
			return nil, fmt.Errorf("域名 %s 未解析到任何 IP 地址", host)
		}
		return nil, fmt.Errorf("域名 %s 未解析到任何 IP 地址", host)
	}
	limit := len(ips)
	if maxIPs > 0 && limit > maxIPs {
		limit = maxIPs
	}
	result := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		result = append(result, ips[i].String())
	}
	return result, nil
}

func scanNSBEntryHTTP(ctx context.Context, item string, fallbackPort int, enableTLS bool, delay int, targetDC string, inputIndex int, traceHost string) (*iptestResult, *nsbFailureRecord) {
	mul := latencyMultiplier(scanModeHTTPing, enableTLS)
	effectiveDelay := int(float64(delay) * mul)

	parts := strings.Fields(item)
	if len(parts) < 1 || len(parts) > 2 {
		record := &nsbFailureRecord{index: inputIndex, phase: "scan", reason: "格式错误", detail: "需要每行格式为: IP [端口]"}
		if len(parts) > 0 {
			record.ipAddr = parts[0]
		}
		if len(parts) > 1 {
			record.port = parts[1]
		}
		return nil, record
	}
	ipAddr := parts[0]
	portStr := strconv.Itoa(fallbackPort)
	if len(parts) == 2 {
		portStr = parts[1]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "端口无效", detail: err.Error()}
	}
	if port <= 0 {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "端口无效", detail: "端口必须大于 0"}
	}

	start := time.Now()
	conn, err := dialContextWithTimeout(ctx, "tcp", net.JoinHostPort(ipAddr, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "TCP连接失败", detail: err.Error()}
	}
	if delay > 0 {
		if time.Since(start).Milliseconds() > int64(effectiveDelay) {
			conn.Close()
			return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "超过延迟阈值", detail: fmt.Sprintf("connect=%dms, effective_delay=%dms", time.Since(start).Milliseconds(), effectiveDelay)}
		}
	}

	connClosed := false
	closeConn := func() {
		if !connClosed {
			connClosed = true
			conn.Close()
		}
	}
	defer closeConn()

	protocol := "http://"
	if enableTLS {
		protocol = "https://"
	}
	traceURL, sniHost := nsbTraceTarget(protocol, traceHost)

	httpCtx, httpCancel := context.WithTimeout(ctx, maxDuration)
	defer httpCancel()
	transport := &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			return conn, nil
		},
		TLSClientConfig: tlsConfigWithRootCAs(sniHost),
	}
	client := http.Client{
		Transport: wrapDebugTransport("nsb-httping", transport),
	}

	reqStart := time.Now()
	req, err := http.NewRequestWithContext(httpCtx, "GET", traceURL, nil)
	if err != nil {
		closeConn()
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "构建请求失败", detail: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "HTTP请求失败", detail: err.Error()}
	}
	reqDuration := time.Since(reqStart)

	if delay > 0 && reqDuration.Milliseconds() > int64(effectiveDelay) {
		resp.Body.Close()
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "TTFB超过延迟阈值", detail: fmt.Sprintf("ttfb=%dms, effective_delay=%dms", reqDuration.Milliseconds(), effectiveDelay)}
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errorBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, &nsbFailureRecord{
			index:  inputIndex,
			ipAddr: ipAddr,
			port:   portStr,
			phase:  "scan",
			reason: "HTTP状态异常",
			detail: formatHTTPFailureDetail(resp.Status, errorBody),
		}
	}

	bodyData, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "读取响应失败", detail: err.Error()}
	}

	trace := parseTraceResponse(string(bodyData))
	dataCenter := trace["colo"]
	locCode := trace["loc"]
	if dataCenter == "" {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "Trace校验失败", detail: "trace 中未返回 colo 字段"}
	}
	if strings.TrimSpace(targetDC) != "" && !strings.EqualFold(dataCenter, strings.TrimSpace(targetDC)) {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "数据中心不匹配", detail: fmt.Sprintf("colo=%s, target=%s", dataCenter, targetDC)}
	}

	loc := locationMap[dataCenter]
	asnNumber, asnOrg := lookupASN(trace["ip"])
	return &iptestResult{
		ipAddr:      ipAddr,
		port:        port,
		dataCenter:  dataCenter,
		locCode:     locCode,
		region:      loc.Region,
		city:        loc.City,
		latency:     fmt.Sprintf("%dms", reqDuration.Milliseconds()),
		lossRate:    0,
		tcpDuration: reqDuration,
		outboundIP:  trace["ip"],
		ipType:      getIPType(trace["ip"]),
		asnNumber:   asnNumber,
		asnOrg:      asnOrg,
		visitScheme: trace["visit_scheme"],
		tlsVersion:  trace["tls"],
		sni:         trace["sni"],
		httpVersion: trace["http"],
		warp:        trace["warp"],
		gateway:     trace["gateway"],
		rbi:         trace["rbi"],
		kex:         trace["kex"],
		timestamp:   trace["ts"],
	}, nil
}

const domainTraceMeasureCount = 3

// domainTraceWarmupAttempts 为阶段一（建连并取 trace 参数）的最大尝试次数。
// 与 cmliu/CF-Pages-BestCF 的 TRACE_RETRY_LIMIT=3 一致：首次失败后最多再试 3 次，合计 4 次；
// 弱网/丢包环境下域名可用数量明显少于 BestCF，主要就是重试次数不足。
const domainTraceWarmupAttempts = 4

// nsbEntryTimeout 返回单条目的总时限。IP 条目沿用 10s；域名条目按"阶段一尝试次数 × 预热超时 +
// 3 次测量 × 测量超时 + 2s 余量"放宽，避免重试尚未用尽就被整体超时截断。
func nsbEntryTimeout(isDomain bool, delay int) time.Duration {
	if !isDomain {
		return 10 * time.Second
	}
	warmup, measure := domainTraceTimeouts(delay)
	return time.Duration(domainTraceWarmupAttempts)*warmup + time.Duration(domainTraceMeasureCount)*measure + 2*time.Second
}

// domainTraceTimeouts 返回阶段一（建连/预热）与阶段二（测量）的单请求超时。
func domainTraceTimeouts(delay int) (time.Duration, time.Duration) {
	warmupTimeout := 3 * time.Second
	measureTimeout := 3 * time.Second
	if delay > 0 {
		warmupTimeout = time.Duration(delay) * time.Millisecond * 3
		if warmupTimeout < 1500*time.Millisecond {
			warmupTimeout = 1500 * time.Millisecond
		}
		if warmupTimeout > maxDuration {
			warmupTimeout = maxDuration
		}
		measureTimeout = time.Duration(delay) * time.Millisecond
		if measureTimeout < 500*time.Millisecond {
			measureTimeout = 500 * time.Millisecond
		}
	}
	return warmupTimeout, measureTimeout
}

// normalizeNSBTraceHost 归一化"IP 探测域名"：接受裸域名或带 scheme 的 URL，返回小写 host。
// 空/非法（无点号或含非常规字符）返回空串，表示沿用默认 speed.cloudflare.com。
func normalizeNSBTraceHost(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimSpace(raw))
	if trimmed == "" {
		return ""
	}
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		trimmed = trimmed[idx+3:]
	}
	if idx := strings.IndexAny(trimmed, "/?#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(trimmed), ".")))
	if trimmed == "" || !strings.Contains(trimmed, ".") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return ""
	}
	return trimmed
}

// nsbTraceTarget 返回 IP 探测使用的 (traceURL, sniHost)。
// traceHost 为空时与历史行为一致（speed.cloudflare.com 的 /cdn-cgi/trace）；
// 设置为节点域名后，探测路径与 vless+ws+tls 节点实际使用的 TLS(SNI)+HTTP 路径一致，
// 通过的 IP 才是真正能跑该域名节点的优选地址（TCP 握手通过 ≠ 节点可用）。
func nsbTraceTarget(protocol, traceHost string) (string, string) {
	host := normalizeNSBTraceHost(traceHost)
	if host == "" {
		return protocol + requestURL, "speed.cloudflare.com"
	}
	return protocol + host + "/cdn-cgi/trace", host
}

func buildDomainTraceURL(scheme, domain string, port int, nonce int64) string {
	authority := domain
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		authority = net.JoinHostPort(domain, strconv.Itoa(port))
	}
	return fmt.Sprintf("%s://%s/cdn-cgi/trace?_t=%d", scheme, authority, nonce)
}

func scanNSBEntryDomain(ctx context.Context, domain string, port int, enableTLS bool, delay int, targetDC string, inputIndex int, traceHost string) (*iptestResult, *nsbFailureRecord) {
	if port <= 0 || port > 65535 {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: strconv.Itoa(port), phase: "scan", reason: "端口无效", detail: "端口必须为 1-65535"}
	}
	scheme := "http"
	if enableTLS {
		scheme = "https"
	}
	// 节点 SNI 覆盖：DNS/建连仍指向优选域名（address），TLS SNI 与 HTTP Host 改为节点域名，
	// 与客户端 vless+ws+tls 节点实际路径一致（address=优选域名 + host/SNI=节点域名）。
	sniHost := normalizeNSBTraceHost(traceHost)
	hostHeader := ""
	if sniHost != "" && !strings.EqualFold(sniHost, domain) {
		hostHeader = sniHost
	}
	warmupTimeout := 3 * time.Second
	if delay > 0 {
		warmupTimeout = time.Duration(delay) * time.Millisecond * 3
		if warmupTimeout < 1500*time.Millisecond {
			warmupTimeout = 1500 * time.Millisecond
		}
		if warmupTimeout > maxDuration {
			warmupTimeout = maxDuration
		}
	}
	transport := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return dialContextWithTimeout(c, network, addr, warmupTimeout)
		},
		TLSHandshakeTimeout: warmupTimeout,
		TLSClientConfig:     tlsConfigWithRootCAs(sniHost),
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 1,
		DisableKeepAlives:   false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: wrapDebugTransport("nsb-domain", transport),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return scanNSBEntryDomainWithClient(ctx, domain, port, scheme, func(nonce int64) string {
		return buildDomainTraceURL(scheme, domain, port, nonce)
	}, client, delay, targetDC, inputIndex, hostHeader)
}

func scanNSBEntryDomainWithClient(
	ctx context.Context,
	domain string,
	port int,
	scheme string,
	makeURL func(nonce int64) string,
	client *http.Client,
	delay int,
	targetDC string,
	inputIndex int,
	hostHeader string,
) (*iptestResult, *nsbFailureRecord) {
	portStr := strconv.Itoa(port)
	warmupTimeout, measureTimeout := domainTraceTimeouts(delay)

	var trace map[string]string
	var lastErr error
	var lastReason string
	var lastDetail string
	for attempt := 0; attempt < domainTraceWarmupAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: "任务已终止", detail: ctx.Err().Error()}
		}
		reqCtx, cancel := context.WithTimeout(ctx, warmupTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, makeURL(time.Now().UnixNano()), nil)
		if err != nil {
			cancel()
			return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: "构建请求失败", detail: err.Error()}
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Cache-Control", "no-cache")
		if hostHeader != "" {
			req.Host = hostHeader
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			lastReason = "域名请求失败"
			lastDetail = err.Error()
			continue
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			cancel()
			lastReason = "HTTP状态异常"
			lastDetail = formatHTTPFailureDetail(resp.Status, body)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if err != nil {
			lastErr = err
			lastReason = "读取响应失败"
			lastDetail = err.Error()
			continue
		}
		parsed := parseTraceResponse(string(body))
		if parsed["colo"] == "" {
			lastReason = "Trace校验失败"
			lastDetail = "trace 中未返回 colo 字段"
			continue
		}
		expectedHost := domain
		if hostHeader != "" {
			expectedHost = hostHeader
		}
		if parsed["h"] != "" && !strings.EqualFold(parsed["h"], expectedHost) {
			lastReason = "Trace域名不匹配"
			lastDetail = fmt.Sprintf("h=%s, target=%s", parsed["h"], expectedHost)
			continue
		}
		trace = parsed
		break
	}
	if trace == nil {
		if lastReason == "" && lastErr != nil {
			lastReason = "域名请求失败"
			lastDetail = lastErr.Error()
		}
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: lastReason, detail: lastDetail}
	}

	dataCenter := trace["colo"]
	if strings.TrimSpace(targetDC) != "" && !strings.EqualFold(dataCenter, strings.TrimSpace(targetDC)) {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: "数据中心不匹配", detail: fmt.Sprintf("colo=%s, target=%s", dataCenter, targetDC)}
	}

	var minDuration time.Duration
	successCount := 0
	failCount := 0
	for i := 0; i < domainTraceMeasureCount; i++ {
		if ctx.Err() != nil {
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, measureTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, makeURL(time.Now().UnixNano()), nil)
		if err != nil {
			cancel()
			failCount++
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Cache-Control", "no-cache")
		if hostHeader != "" {
			req.Host = hostHeader
		}
		started := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			failCount++
			continue
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			cancel()
			failCount++
			continue
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if readErr != nil {
			failCount++
			continue
		}
		elapsed := time.Since(started)
		if successCount == 0 || elapsed < minDuration {
			minDuration = elapsed
		}
		successCount++
	}
	if successCount == 0 {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: "域名延迟测速失败", detail: "连续 3 次 GET /cdn-cgi/trace 均失败"}
	}
	if delay > 0 && minDuration.Milliseconds() > int64(delay) {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: domain, port: portStr, phase: "scan", reason: "超过延迟阈值", detail: fmt.Sprintf("min_rtt=%dms, delay=%dms", minDuration.Milliseconds(), delay)}
	}

	visitScheme := trace["visit_scheme"]
	if visitScheme == "" {
		visitScheme = scheme
	}
	loc := locationMap[dataCenter]
	asnNumber, asnOrg := lookupASN(trace["ip"])
	return &iptestResult{
		ipAddr:        domain,
		originalInput: domain,
		port:          port,
		dataCenter:    dataCenter,
		locCode:       trace["loc"],
		region:        loc.Region,
		city:          loc.City,
		latency:       fmt.Sprintf("%dms", minDuration.Milliseconds()),
		lossRate:      float64(failCount) / float64(successCount+failCount),
		tcpDuration:   minDuration,
		outboundIP:    trace["ip"],
		ipType:        getIPType(trace["ip"]),
		asnNumber:     asnNumber,
		asnOrg:        asnOrg,
		visitScheme:   visitScheme,
		tlsVersion:    trace["tls"],
		sni:           trace["sni"],
		httpVersion:   trace["http"],
		warp:          trace["warp"],
		gateway:       trace["gateway"],
		rbi:           trace["rbi"],
		kex:           trace["kex"],
		timestamp:     trace["ts"],
	}, nil
}

func scanNSBEntry(ctx context.Context, item string, fallbackPort int, enableTLS bool, delay int, targetDC string, inputIndex int, traceHost string) (*iptestResult, *nsbFailureRecord) {
	parts := strings.Fields(item)
	if len(parts) < 1 || len(parts) > 2 {
		record := &nsbFailureRecord{index: inputIndex, phase: "scan", reason: "格式错误", detail: "需要每行格式为: IP [端口]"}
		if len(parts) > 0 {
			record.ipAddr = parts[0]
		}
		if len(parts) > 1 {
			record.port = parts[1]
		}
		return nil, record
	}
	ipAddr := parts[0]
	portStr := strconv.Itoa(fallbackPort)
	if len(parts) == 2 {
		portStr = parts[1]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "端口无效", detail: err.Error()}
	}
	if port <= 0 {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "端口无效", detail: "端口必须大于 0"}
	}

	const nsbLatencyAttempts = 3
	successCount := 0
	var totalLatency time.Duration
	var firstConn net.Conn

	for i := 0; i < nsbLatencyAttempts; i++ {
		start := time.Now()
		conn, err := dialContextWithTimeout(ctx, "tcp", net.JoinHostPort(ipAddr, strconv.Itoa(port)), timeout)
		if err != nil {
			continue
		}
		tcpDuration := time.Since(start)
		if delay > 0 && tcpDuration.Milliseconds() > int64(delay) {
			conn.Close()
			continue
		}
		successCount++
		totalLatency += tcpDuration
		if firstConn == nil {
			firstConn = conn
		} else {
			conn.Close()
		}
	}
	if successCount == 0 {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "TCP连接失败", detail: fmt.Sprintf("%d次连接均失败或超过延迟阈值", nsbLatencyAttempts)}
	}
	conn := firstConn
	tcpDuration := totalLatency / time.Duration(successCount)
	lossRate := float64(nsbLatencyAttempts-successCount) / float64(nsbLatencyAttempts)

	connClosed := false
	closeConn := func() {
		if !connClosed {
			connClosed = true
			conn.Close()
		}
	}
	defer closeConn()

	protocol := "http://"
	if enableTLS {
		protocol = "https://"
	}
	traceURL, sniHost := nsbTraceTarget(protocol, traceHost)

	start := time.Now()
	httpCtx, httpCancel := context.WithTimeout(ctx, maxDuration)
	defer httpCancel()
	transport := &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			return conn, nil
		},
		TLSClientConfig: tlsConfigWithRootCAs(sniHost),
	}
	client := http.Client{
		Transport: wrapDebugTransport("nsb-trace", transport),
	}
	req, err := http.NewRequestWithContext(httpCtx, "GET", traceURL, nil)
	if err != nil {
		closeConn()
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "构建请求失败", detail: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "Trace请求失败", detail: err.Error()}
	}
	duration := time.Since(start)
	if duration > maxDuration {
		resp.Body.Close()
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "Trace请求超时", detail: fmt.Sprintf("duration=%dms, max=%dms", duration.Milliseconds(), maxDuration.Milliseconds())}
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errorBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, &nsbFailureRecord{
			index:  inputIndex,
			ipAddr: ipAddr,
			port:   portStr,
			phase:  "scan",
			reason: "HTTP状态异常",
			detail: formatHTTPFailureDetail(resp.Status, errorBody),
		}
	}

	bodyData, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if err != nil {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "读取响应失败", detail: err.Error()}
	}

	trace := parseTraceResponse(string(bodyData))
	dataCenter := trace["colo"]
	locCode := trace["loc"]
	if dataCenter == "" {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "Trace校验失败", detail: "trace 中未返回 colo 字段"}
	}
	if strings.TrimSpace(targetDC) != "" && !strings.EqualFold(dataCenter, strings.TrimSpace(targetDC)) {
		return nil, &nsbFailureRecord{index: inputIndex, ipAddr: ipAddr, port: portStr, phase: "scan", reason: "数据中心不匹配", detail: fmt.Sprintf("colo=%s, target=%s", dataCenter, targetDC)}
	}

	loc := locationMap[dataCenter]
	asnNumber, asnOrg := lookupASN(trace["ip"])
	return &iptestResult{
		ipAddr:      ipAddr,
		port:        port,
		dataCenter:  dataCenter,
		locCode:     locCode,
		region:      loc.Region,
		city:        loc.City,
		latency:     fmt.Sprintf("%dms", tcpDuration.Milliseconds()),
		lossRate:    lossRate,
		tcpDuration: tcpDuration,
		outboundIP:  trace["ip"],
		ipType:      getIPType(trace["ip"]),
		asnNumber:   asnNumber,
		asnOrg:      asnOrg,
		visitScheme: trace["visit_scheme"],
		tlsVersion:  trace["tls"],
		sni:         trace["sni"],
		httpVersion: trace["http"],
		warp:        trace["warp"],
		gateway:     trace["gateway"],
		rbi:         trace["rbi"],
		kex:         trace["kex"],
		timestamp:   trace["ts"],
	}, nil
}

func hasAnyRealDelayTested(results []iptestResult) bool {
	for i := range results {
		if results[i].realDelayTested {
			return true
		}
	}
	return false
}

func realDelaySortBucket(res iptestResult) int {
	if res.realDelayMs > 0 {
		return 0
	}
	if !res.realDelayTested {
		return 1
	}
	return 2
}

func sortNSBResults(results []iptestResult, speedTest int) {
	respectRealDelay := hasAnyRealDelayTested(results)
	if speedTest > 0 {
		sort.Slice(results, func(i, j int) bool {
			if respectRealDelay {
				bi, bj := realDelaySortBucket(results[i]), realDelaySortBucket(results[j])
				if bi != bj {
					return bi < bj
				}
			}
			if results[i].speedQualified != results[j].speedQualified {
				return results[i].speedQualified
			}
			if results[i].lossRate != results[j].lossRate {
				return results[i].lossRate < results[j].lossRate
			}
			if results[i].speedTested != results[j].speedTested {
				return results[i].speedTested
			}
			if results[i].speedQualified && results[i].downloadSpeed != results[j].downloadSpeed {
				return results[i].downloadSpeed > results[j].downloadSpeed
			}
			if respectRealDelay && results[i].realDelayMs > 0 && results[j].realDelayMs > 0 && results[i].realDelayMs != results[j].realDelayMs {
				return results[i].realDelayMs < results[j].realDelayMs
			}
			return results[i].tcpDuration < results[j].tcpDuration
		})
		return
	}

	sort.Slice(results, func(i, j int) bool {
		if respectRealDelay {
			bi, bj := realDelaySortBucket(results[i]), realDelaySortBucket(results[j])
			if bi != bj {
				return bi < bj
			}
			if bi == 0 {
				if results[i].realDelaySuccess != results[j].realDelaySuccess {
					return results[i].realDelaySuccess > results[j].realDelaySuccess
				}
				if results[i].realDelayMs != results[j].realDelayMs {
					return results[i].realDelayMs < results[j].realDelayMs
				}
			}
		}
		if results[i].lossRate != results[j].lossRate {
			return results[i].lossRate < results[j].lossRate
		}
		return results[i].tcpDuration < results[j].tcpDuration
	})
}

func runNSBScanWorkers(ctx context.Context, total, maxWorkers, resultLimit int, onProgress func(current int), work func(idx int) int) bool {
	if total == 0 {
		return false
	}
	if maxWorkers <= 0 {
		maxWorkers = 1
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	inFlight := 0
	wasCanceled := false
	completion := make(chan int, maxWorkers)

	worker := func() {
		defer wg.Done()
		for idx := range jobs {
			select {
			case <-ctx.Done():
				return
			default:
			}
			acceptedTotal := work(idx)
			select {
			case completion <- acceptedTotal:
			case <-ctx.Done():
				return
			}
		}
	}

	workers := min(maxWorkers, total)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go worker()
	}

	next := 0
	for next < total {
		if wasCanceled {
			break
		}
		mu.Lock()
		shouldStop := resultLimit > 0 && accepted >= resultLimit
		mu.Unlock()
		if shouldStop {
			break
		}
		select {
		case <-ctx.Done():
			wasCanceled = true
			next = total
		case acceptedTotal := <-completion:
			mu.Lock()
			inFlight--
			if acceptedTotal > accepted {
				accepted = acceptedTotal
			}
			currentAccepted := accepted
			mu.Unlock()
			if onProgress != nil {
				onProgress(currentAccepted)
			}
		case jobs <- next:
			mu.Lock()
			inFlight++
			mu.Unlock()
			next++
		}
	}
	close(jobs)
	if wasCanceled {
		return true
	}
	for {
		mu.Lock()
		remaining := inFlight
		mu.Unlock()
		if remaining <= 0 {
			break
		}
		var acceptedTotal int
		select {
		case <-ctx.Done():
			return true
		case acceptedTotal = <-completion:
		}
		mu.Lock()
		inFlight--
		if acceptedTotal > accepted {
			accepted = acceptedTotal
		}
		currentAccepted := accepted
		mu.Unlock()
		if onProgress != nil {
			onProgress(currentAccepted)
		}
	}
	return wasCanceled
}

func runNSBDownloadSpeed(ctx context.Context, ip string, port int, enableTLS bool, testURL string) (float64, string) {
	const speedWindow = 10 * time.Second
	const speedMaxBytes = 200 * 1024 * 1024

	scheme := "http"
	if enableTLS {
		scheme = "https"
	}

	parsedURL, err := parseSpeedTestURL(testURL, scheme)
	if err != nil {
		return 0, "测速地址解析失败: " + err.Error()
	}

	transport := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return dialContextWithTimeout(c, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 5*time.Second)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig:       tlsConfigWithRootCAs(parsedURL.Hostname()),
		DisableCompression:    true,
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: wrapDebugTransport("nsb-speed", transport),
	}

	speedCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(speedCtx, "GET", parsedURL.String(), nil)
	if err != nil {
		return 0, "测速请求构建失败: " + err.Error()
	}
	req.Host = parsedURL.Host
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, "测速任务已终止"
		}
		return 0, "测速请求失败: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, formatSpeedHTTPFailure(resp.StatusCode)
	}

	measuredStart := time.Now()
	buf := make([]byte, 32*1024)
	type readChunk struct {
		n   int
		err error
	}
	chunks := make(chan readChunk, 16)
	readerDone := make(chan struct{})
	safeGo("nsb-speed-reader", nil, func() {
		defer close(readerDone)
		for {
			n, err := resp.Body.Read(buf)
			select {
			case chunks <- readChunk{n: n, err: err}:
			case <-speedCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	})

	windowTimer := time.NewTimer(speedWindow)
	defer windowTimer.Stop()

	var written int64
	for {
		select {
		case <-ctx.Done():
			cancel()
			resp.Body.Close()
			<-readerDone
			return 0, "测速任务已终止"
		case <-windowTimer.C:
			cancel()
			resp.Body.Close()
			<-readerDone
			goto done
		case chunk := <-chunks:
			if chunk.n > 0 {
				written += int64(chunk.n)
				if written >= speedMaxBytes {
					cancel()
					resp.Body.Close()
					<-readerDone
					goto done
				}
			}
			if chunk.err != nil {
				if chunk.err != io.EOF {
					cancel()
					resp.Body.Close()
					<-readerDone
					return 0, "测速下载失败: " + chunk.err.Error()
				}
				cancel()
				resp.Body.Close()
				<-readerDone
				goto done
			}
		}
	}

done:
	if written <= 0 {
		return 0, "0MB/s"
	}
	duration := time.Since(measuredStart)
	if duration <= 0 {
		return 0, "测速耗时异常: duration<=0"
	}

	return float64(written) / duration.Seconds() / 1024, ""
}

const (
	defaultScanThreads    = 16
	maxScanThreads        = 512
	maxNSBCIDRSampleLimit = 512
)

func clampScanThreads(n int) int {
	if n <= 0 {
		return defaultScanThreads
	}
	if n > maxScanThreads {
		return maxScanThreads
	}
	return n
}

func calcNSBCIDRSampleLimit(resultLimit int) int {
	if resultLimit <= 0 {
		return maxNSBCIDRSampleLimit
	}
	limit := resultLimit * 3
	if limit > maxNSBCIDRSampleLimit {
		limit = maxNSBCIDRSampleLimit
	}
	return limit
}

func runNSBTargetDownloadSpeed(ctx context.Context, target string, port int, enableTLS bool, rawSpeedURL string) (float64, string) {
	effectiveURL := rawSpeedURL
	isDomain := isDomainNSBOriginalInput(target)
	if isDomain && isAutoSpeedURL(rawSpeedURL) {
		if strings.Contains(strings.ToLower(resolveSpeedTestURL(rawSpeedURL)), "cf.090227.xyz") {
			effectiveURL = cloudflareSpeedURL
		}
	}
	speed, errText := runNSBDownloadSpeed(ctx, target, port, enableTLS, effectiveURL)
	if isDomain && strings.Contains(errText, "403") && strings.Contains(strings.ToLower(effectiveURL), "cf.090227.xyz") {
		return runNSBDownloadSpeed(ctx, target, port, enableTLS, cloudflareSpeedURL)
	}
	return speed, errText
}

func resolveNSBRowTLS(visitScheme string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(visitScheme)) {
	case "https":
		return true
	case "http":
		return false
	default:
		return fallback
	}
}

func runNSBTask(ctx context.Context, session *appSession, fileName, fileContent, outFile string, maxThreads, fallbackPort, speedTest int, speedURL string, enableTLS bool, delay int, resultLimit int, targetDC string, speedMin float64, speedLimit int, compact bool, scanMode string, reallinkHost string, traceHost string, realDelay *vlessRealDelayOptions) {
	session.sendWSMessage("log", fmt.Sprintf("开始非标优选：%s", fileName))

	if fallbackPort <= 0 {
		session.sendWSMessage("error", "备用端口必须为 1-65535")
		return
	}
	if resultLimit <= 0 {
		session.sendWSMessage("error", "延迟结果上限必须是非 0 正整数")
		return
	}
	maxThreads = clampScanThreads(maxThreads)

	cidrSampleLimit := calcNSBCIDRSampleLimit(resultLimit)

	targets, cidrCount, cidrSampled := parseNSBInputsWithCIDRLimit(fileContent, fallbackPort, cidrSampleLimit)
	if len(targets) == 0 {
		session.sendWSMessage("error", "输入内容中未找到有效的 IP、域名或 CIDR 目标")
		return
	}
	if cidrCount > 0 {
		session.sendWSMessage("log", fmt.Sprintf("检测到 %d 条 CIDR 网段，已随机采样 %d 个待扫描地址", cidrCount, cidrSampled))
	}
	expandedEntries := make([]struct {
		ip            string
		port          int
		originalInput string
		isDomain      bool
	}, 0, len(targets))
	seenExpanded := make(map[string]bool, len(targets))
	duplicateExpanded := 0
	domainCount := 0
	for _, target := range targets {
		if target.port <= 0 {
			if debugMode {
				recordAllDebugError("nsb_parse", fmt.Sprintf("端口无效: %s %d", target.host, target.port))
			}
			continue
		}
		key := fmt.Sprintf("%s %d", target.host, target.port)
		if seenExpanded[key] {
			duplicateExpanded++
			continue
		}
		seenExpanded[key] = true
		isDomain := isDomainNSBOriginalInput(target.host)
		if isDomain {
			domainCount++
		}
		expandedEntries = append(expandedEntries, struct {
			ip            string
			port          int
			originalInput string
			isDomain      bool
		}{target.host, target.port, target.originalInput, isDomain})
	}

	if len(expandedEntries) == 0 {
		session.sendWSMessage("error", "没有可扫描的有效地址")
		return
	}
	if len(expandedEntries) > 1 {
		rand.Shuffle(len(expandedEntries), func(i, j int) {
			expandedEntries[i], expandedEntries[j] = expandedEntries[j], expandedEntries[i]
		})
	}

	if domainCount > 0 {
		session.sendWSMessage("log", fmt.Sprintf("检测到 %d 条优选域名，跳过预解析，固定按 HTTP 探测 /cdn-cgi/trace（TCPing/HTTPing 选项仅对 IP 生效，实时按延迟排序）", domainCount))
	}
	if host := normalizeNSBTraceHost(traceHost); host != "" {
		session.sendWSMessage("log", fmt.Sprintf("节点 SNI/探测域名: %s（IP 与优选域名均按该域名的 TLS(SNI)+HTTP 路径探测，通过的结果可直接作为节点 address）", host))
	}
	if duplicateExpanded > 0 {
		session.sendWSMessage("log", fmt.Sprintf("输入 %d 条记录，去重后共 %d 个目标（已去重 %d 个重复项）", len(targets), len(expandedEntries), duplicateExpanded))
	} else {
		session.sendWSMessage("log", fmt.Sprintf("输入 %d 条记录，共 %d 个待测目标", len(targets), len(expandedEntries)))
	}
	session.sendWSMessage("log", fmt.Sprintf("开始扫描：%d 个目标，结果上限=%d", len(expandedEntries), resultLimit))

	nsbResults := make([]iptestResult, 0, len(expandedEntries))
	resMutex := &sync.Mutex{}
	var failures []nsbFailureRecord
	var failMutex sync.Mutex
	if debugMode {
		failures = make([]nsbFailureRecord, 0, len(expandedEntries))
		defer func() {
			for _, failure := range sortedNSBFailures(failures) {
				recordAllDebugError("nsb_failure", fmt.Sprintf("ip=%s port=%s phase=%s reason=%s detail=%s", failure.ipAddr, failure.port, failure.phase, failure.reason, failure.detail))
			}
		}()
	}

	totalEntries := len(expandedEntries)
	total := totalEntries
	limitCapped := resultLimit > 0 && resultLimit < totalEntries
	if limitCapped {
		total = resultLimit
	}
	var testedCount atomic.Int64
	if limitCapped {
		reportNSBProgress(session, "scan", 0, total, "扫描中 · 已测 0")
	} else {
		reportNSBProgress(session, "scan", 0, total, "扫描中 · 可用 0")
	}
	wasCanceled := runNSBScanWorkers(ctx, totalEntries, maxThreads, resultLimit, func(current int) {
		tested := int(testedCount.Load())
		if limitCapped {
			reportNSBProgress(session, "scan", min(current, total), total, fmt.Sprintf("扫描中 · 已测 %d", tested))
		} else {
			reportNSBProgress(session, "scan", min(tested, total), total, fmt.Sprintf("扫描中 · 可用 %d", current))
		}
	}, func(idx int) int {
		defer testedCount.Add(1)
		entry := expandedEntries[idx]
		itemCtx, itemCancel := context.WithTimeout(ctx, nsbEntryTimeout(entry.isDomain, delay))
		defer itemCancel()

		select {
		case <-itemCtx.Done():
			return 0
		default:
		}

		var res *iptestResult
		var failure *nsbFailureRecord
		if entry.isDomain {
			res, failure = scanNSBEntryDomain(itemCtx, entry.ip, entry.port, enableTLS, delay, targetDC, idx, traceHost)
		} else {
			item := fmt.Sprintf("%s %d", entry.ip, entry.port)
			if scanMode == scanModeHTTPing {
				res, failure = scanNSBEntryHTTP(itemCtx, item, fallbackPort, enableTLS, delay, targetDC, idx, traceHost)
			} else {
				res, failure = scanNSBEntry(itemCtx, item, fallbackPort, enableTLS, delay, targetDC, idx, traceHost)
			}
		}
		if res != nil {
			res.originalInput = entry.originalInput
		}
		if debugMode && failure != nil {
			failMutex.Lock()
			failures = append(failures, *failure)
			failMutex.Unlock()
		}
		if res == nil {
			return 0
		}

		resMutex.Lock()
		nsbResults = append(nsbResults, *res)
		accepted := len(nsbResults)
		resMutex.Unlock()
		session.sendWSMessage("nsb_scan_result", res.toNSBLiveMessage("", compact))
		return accepted
	})

	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", "非标优选延迟扫描已终止，正在整理已扫描到的数据...")
	}

	if len(nsbResults) == 0 {
		if wasCanceled || ctx.Err() != nil {
			session.sendWSMessage("log", "非标优选延迟扫描已终止，当前没有可整理的有效 IP。")
			return
		}
		session.sendWSMessage("error", "未发现有效 IP")
		return
	}

	sortNSBResults(nsbResults, 0)
	if resultLimit > 0 && len(nsbResults) > resultLimit {
		nsbResults = nsbResults[:resultLimit]
	}
	sortedScanRows := make([]nsbScanMessage, 0, len(nsbResults))
	for i := range nsbResults {
		msg := nsbResults[i].toNSBLiveMessage("", compact)
		sortedScanRows = append(sortedScanRows, msg)
	}
	session.sendWSMessage("nsb_scan_sorted", sortedScanRows)

	reallinkHost = strings.TrimSpace(reallinkHost)
	if reallinkHost != "" && !wasCanceled && ctx.Err() == nil {
		kept, _, _ := runNSBReallinkFilter(ctx, session, nsbResults, reallinkHost)
		nsbResults = kept
		if len(nsbResults) == 0 {
			session.sendWSMessage("error", "链路复验后未发现可用 IP")
			return
		}
		sortedScanRows = make([]nsbScanMessage, 0, len(nsbResults))
		for i := range nsbResults {
			sortedScanRows = append(sortedScanRows, nsbResults[i].toNSBLiveMessage("", compact))
		}
		session.sendWSMessage("nsb_scan_sorted", sortedScanRows)
	}

	if realDelay != nil && strings.TrimSpace(realDelay.URI) != "" && !wasCanceled && ctx.Err() == nil {
		var rdCanceled bool
		nsbResults, rdCanceled = runNSBRealDelayBatch(ctx, session, nsbResults, *realDelay, compact)
		if rdCanceled {
			wasCanceled = true
		}
		if len(nsbResults) == 0 {
			session.sendWSMessage("error", "真连接测试后未发现可用 IP")
			return
		}
		sortedScanRows = make([]nsbScanMessage, 0, len(nsbResults))
		for i := range nsbResults {
			sortedScanRows = append(sortedScanRows, nsbResults[i].toNSBLiveMessage("", compact))
		}
		session.sendWSMessage("nsb_scan_sorted", sortedScanRows)
	}

	completionStatus := "complete"
	completionMessage := "测试完成"
	qualifiedCount := 0
	if (wasCanceled || ctx.Err() != nil) && speedTest > 0 && speedLimit > 0 {
		completionStatus = "partial"
		completionMessage = "任务已手动终止，已整理当前扫描结果"
	}
	if !wasCanceled && ctx.Err() == nil && speedTest > 0 && speedLimit > 0 {
		session.sendWSMessage("log", fmt.Sprintf("开始测速：%d 条记录，线程数=%d，目标上限=%d，测速阈值=%.2fMB/s", len(nsbResults), speedTest, speedLimit, speedMin))

		reportNSBProgress(session, "speed", 0, speedLimit, "测速中")
		speedCanceled, rateLimited := runNSBSpeedWorkers(ctx, nsbResults, speedTest, speedLimit, speedMin, func(tested, qualified int) {
			reportNSBProgress(session, "speed", min(qualified, speedLimit), speedLimit, "测速中")
		}, func(idx int, speedErr string) {
			res := &nsbResults[idx]
			session.sendWSMessage("nsb_scan_result", res.toNSBLiveMessage(res.speedText, compact))
			if debugMode && speedErr != "" {
				failMutex.Lock()
				failures = append(failures, nsbFailureRecord{
					index:  idx,
					ipAddr: res.ipAddr,
					port:   strconv.Itoa(res.port),
					phase:  "speed",
					reason: "测速失败",
					detail: speedErr,
				})
				failMutex.Unlock()
			}
		}, func(workCtx context.Context, idx int) (float64, string) {
			res := &nsbResults[idx]
			return runNSBTargetDownloadSpeed(workCtx, res.ipAddr, res.port, enableTLS, speedURL)
		})
		if speedCanceled {
			wasCanceled = true
		}
		if rateLimited {
			session.sendWSMessage("log", speedRateLimitMessage)
		}
		qualifiedCount = countNSBQualified(nsbResults)
		sortNSBResults(nsbResults, speedTest)
		if rateLimited {
			completionStatus = "partial"
			completionMessage = "检测到触发速率限制，已整理当前可用结果"
		} else if qualifiedCount == 0 {
			completionStatus = "failed"
			completionMessage = "未找到符合要求的结果"
		} else if speedLimit > 0 && qualifiedCount < speedLimit {
			completionStatus = "partial"
			completionMessage = "测试完成，未能完成任务需求结果"
		}
	}

	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", "非标测速任务已终止，正在整理当前可用测速结果...")
		completionStatus = "partial"
		completionMessage = "任务已手动终止，已整理当前可用结果"
	}

	if err := writeNSBCSV(outFile, nsbResults, speedTest, compact, scanMode); err != nil {
		session.sendWSMessage("error", "导出 CSV 失败: "+err.Error())
		return
	}
	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("nsb_csv_ready", map[string]interface{}{"file": outFile, "status": completionStatus, "message": completionMessage, "rows": len(nsbResults), "qualifiedCount": qualifiedCount})
	}

	headers := nsbCSVHeaders(compact, scanMode)
	rows := nsbCSVRows(nsbResults, speedTest > 0, compact, scanMode)

	session.sendWSMessage("nsb_csv_complete", nsbCSVCompletePayload{Headers: headers, Rows: rows, File: outFile, Status: completionStatus, Message: completionMessage, QualifiedCount: qualifiedCount})
	session.sendWSMessage("log", fmt.Sprintf("非标优选完成，结果文件: %s", outFile))
}

func checkReallinkCandidate(ctx context.Context, ipAddr string, port int, probeHost string) (bool, string, string) {
	conn, err := dialContextWithTimeout(ctx, "tcp", net.JoinHostPort(ipAddr, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, "tcp_connect_failed", err.Error()
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{ServerName: probeHost, InsecureSkipVerify: true})
	if err := tlsConn.SetDeadline(time.Now().Add(maxDuration)); err != nil {
		return false, "tls_setup_failed", err.Error()
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false, "tls_handshake_failed", err.Error()
	}

	request := "GET / HTTP/1.1\r\nHost: " + probeHost + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(request)); err != nil {
		return false, "http_write_failed", err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return false, "http_read_failed", err.Error()
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil && len(body) == 0 {
		return false, "http_read_failed", err.Error()
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false, "http_bad_status", fmt.Sprintf("status=%d, body=%s", resp.StatusCode, sanitizeErrorText(string(body), 120))
	}
	if len(body) >= 64*1024 {
		return false, "invalid_response", fmt.Sprintf("status=%d, 响应体超过截断阈值，疑似非探针服务", resp.StatusCode)
	}
	var payload struct {
		Probe  string `json:"probe"`
		IP     string `json:"ip"`
		IPType string `json:"ipType"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, "invalid_response", fmt.Sprintf("status=%d, body=%s", resp.StatusCode, sanitizeErrorText(string(body), 120))
	}
	if !strings.Contains(strings.TrimSpace(payload.Probe), "cfdata") {
		return false, "invalid_response", "探针响应缺少目标标记"
	}
	if net.ParseIP(strings.TrimSpace(payload.IP)) == nil {
		return false, "invalid_response", "探针响应缺少有效出口 IP"
	}
	return true, "", ""
}

func runNSBReallinkFilter(ctx context.Context, session *appSession, results []iptestResult, probeHost string) ([]iptestResult, int, int) {
	total := len(results)
	session.sendWSMessage("log", fmt.Sprintf("开始链路复验：%d 条记录，探针=%s，并发=10", total, probeHost))
	reportNSBProgress(session, "reallink", 0, total, "链路复验中")

	keep := make([]bool, total)
	reasonCounts := map[string]int{}
	countMutex := sync.Mutex{}
	var failures []nsbFailureRecord
	var failMutex sync.Mutex

	wasCanceled := runBoundedWorkers(ctx, total, 10, 10, func(current, total int) {
		reportNSBProgress(session, "reallink", min(current, total), total, "链路复验中")
	}, func(idx int) {
		defer func() {
			if r := recover(); r != nil {
				countMutex.Lock()
				reasonCounts["worker_panic"]++
				countMutex.Unlock()
				fmt.Printf("reallink worker panic (idx=%d): %v\n%s\n", idx, r, debug.Stack())
			}
		}()
		select {
		case <-ctx.Done():
			return
		default:
		}
		res := &results[idx]
		ok, reason, detail := checkReallinkCandidate(ctx, res.ipAddr, res.port, probeHost)
		countMutex.Lock()
		if ok {
			keep[idx] = true
		} else {
			reasonCounts[reason]++
		}
		countMutex.Unlock()
		if debugMode && !ok {
			failMutex.Lock()
			failures = append(failures, nsbFailureRecord{index: idx, ipAddr: res.ipAddr, port: strconv.Itoa(res.port), phase: "reallink", reason: reason, detail: detail})
			failMutex.Unlock()
		}
	})

	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", "链路复验已终止，保留当前全部结果")
		return results, total, 0
	}

	kept := make([]iptestResult, 0, total)
	for i := range results {
		if keep[i] {
			kept = append(kept, results[i])
		}
	}
	removed := total - len(kept)
	session.sendWSMessage("log", fmt.Sprintf("链路复验完成：可用 %d / 不可用 %d", len(kept), removed))
	if removed > 0 {
		session.sendWSMessage("log", formatFailureSummary("链路复验剔除", reasonCounts, map[string]string{}))
	}
	if debugMode {
		for _, failure := range sortedNSBFailures(failures) {
			recordAllDebugError("reallink_failure", fmt.Sprintf("ip=%s port=%s phase=%s reason=%s detail=%s", failure.ipAddr, failure.port, failure.phase, failure.reason, failure.detail))
		}
	}
	return kept, len(kept), removed
}

func runNSBReallinkTask(ctx context.Context, session *appSession, rows []nsbScanMessage, reallinkHost string, speedTest int, speedURL string, enableTLS bool, speedMin float64, speedLimit int, compact bool, scanMode string, outFile string) {
	reallinkHost = strings.TrimSpace(reallinkHost)
	if reallinkHost == "" {
		session.sendWSMessage("error", "链路复验未配置探针域名（relinkhost）")
		return
	}
	results := make([]iptestResult, 0, len(rows))
	for _, row := range rows {
		if res, ok := nsbMessageToResult(row); ok {
			results = append(results, res)
		}
	}
	if len(results) == 0 {
		session.sendWSMessage("error", "没有可复验的非标结果")
		return
	}

	kept, _, _ := runNSBReallinkFilter(ctx, session, results, reallinkHost)
	wasCanceled := ctx.Err() != nil
	results = kept
	if len(results) == 0 {
		session.sendWSMessage("error", "链路复验后未发现可用 IP")
		return
	}
	sortedRows := make([]nsbScanMessage, 0, len(results))
	for i := range results {
		sortedRows = append(sortedRows, results[i].toNSBLiveMessage("", compact))
	}
	session.sendWSMessage("nsb_scan_sorted", sortedRows)

	completionStatus := "complete"
	completionMessage := "测试完成"
	qualifiedCount := 0
	if wasCanceled {
		completionStatus = "partial"
		completionMessage = "任务已手动终止，已整理当前可用结果"
	} else if speedTest > 0 && speedLimit > 0 {
		session.sendWSMessage("log", fmt.Sprintf("开始测速：%d 条记录，线程数=%d，目标上限=%d，测速阈值=%.2fMB/s", len(results), speedTest, speedLimit, speedMin))
		reportNSBProgress(session, "speed", 0, speedLimit, "测速中")
		speedCanceled, rateLimited := runNSBSpeedWorkers(ctx, results, speedTest, speedLimit, speedMin, func(tested, qualified int) {
			reportNSBProgress(session, "speed", min(qualified, speedLimit), speedLimit, "测速中")
		}, func(idx int, speedErr string) {
			res := &results[idx]
			session.sendWSMessage("nsb_scan_result", res.toNSBLiveMessage(res.speedText, compact))
		}, func(workCtx context.Context, idx int) (float64, string) {
			res := &results[idx]
			return runNSBDownloadSpeed(workCtx, res.ipAddr, res.port, enableTLS, speedURL)
		})
		if speedCanceled || ctx.Err() != nil {
			wasCanceled = true
		}
		if rateLimited {
			session.sendWSMessage("log", speedRateLimitMessage)
		}
		qualifiedCount = countNSBQualified(results)
		sortNSBResults(results, speedTest)
		if wasCanceled {
			completionStatus = "partial"
			completionMessage = "任务已手动终止，已整理当前可用结果"
		} else if rateLimited {
			completionStatus = "partial"
			completionMessage = "检测到触发速率限制，已整理当前可用结果"
		} else if qualifiedCount == 0 {
			completionStatus = "failed"
			completionMessage = "未找到符合要求的结果"
		} else if speedLimit > 0 && qualifiedCount < speedLimit {
			completionStatus = "partial"
			completionMessage = "测试完成，未能完成任务需求结果"
		}
		sortedRows = make([]nsbScanMessage, 0, len(results))
		for i := range results {
			sortedRows = append(sortedRows, results[i].toNSBLiveMessage(results[i].speedText, compact))
		}
		session.sendWSMessage("nsb_scan_sorted", sortedRows)
	}

	if err := writeNSBCSV(outFile, results, speedTest, compact, scanMode); err != nil {
		session.sendWSMessage("error", "导出 CSV 失败: "+err.Error())
		return
	}
	if wasCanceled {
		session.sendWSMessage("nsb_csv_ready", map[string]interface{}{"file": outFile, "status": completionStatus, "message": completionMessage, "rows": len(results), "qualifiedCount": qualifiedCount})
	}
	headers := nsbCSVHeaders(compact, scanMode)
	csvRows := nsbCSVRows(results, speedTest > 0, compact, scanMode)
	session.sendWSMessage("nsb_csv_complete", nsbCSVCompletePayload{Headers: headers, Rows: csvRows, File: outFile, Status: completionStatus, Message: completionMessage, QualifiedCount: qualifiedCount})
	session.sendWSMessage("log", fmt.Sprintf("链路复验完成，结果文件: %s", outFile))
}

func runNSBRealDelayTask(ctx context.Context, session *appSession, rows []nsbScanMessage, opts vlessRealDelayOptions, compact bool, scanMode string, outFile string) {
	results := make([]iptestResult, 0, len(rows))
	for _, row := range rows {
		if res, ok := nsbMessageToResult(row); ok {
			results = append(results, res)
		}
	}
	if len(results) == 0 {
		session.sendWSMessage("error", "没有可测试的非标结果")
		return
	}
	results, wasCanceled := runNSBRealDelayBatch(ctx, session, results, opts, compact)
	if len(results) == 0 {
		session.sendWSMessage("error", "真连接测试后未发现可用 IP")
		return
	}
	sortedRows := make([]nsbScanMessage, 0, len(results))
	for i := range results {
		sortedRows = append(sortedRows, results[i].toNSBLiveMessage(results[i].speedText, compact))
	}
	session.sendWSMessage("nsb_scan_sorted", sortedRows)

	completionStatus := "complete"
	completionMessage := "真连接测试完成"
	if wasCanceled || ctx.Err() != nil {
		completionStatus = "partial"
		completionMessage = "真连接测试已终止，已整理当前结果"
	}
	hasSpeed := false
	for _, res := range results {
		if strings.TrimSpace(res.speedText) != "" && strings.TrimSpace(res.speedText) != "-" && strings.TrimSpace(res.speedText) != "未测速" {
			hasSpeed = true
			break
		}
	}
	speedFlag := 0
	if hasSpeed {
		speedFlag = 1
	}
	if err := writeNSBCSV(outFile, results, speedFlag, compact, scanMode); err != nil {
		session.sendWSMessage("error", "导出 CSV 失败: "+err.Error())
		return
	}
	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("nsb_csv_ready", map[string]interface{}{"file": outFile, "status": completionStatus, "message": completionMessage, "rows": len(results), "qualifiedCount": countNSBQualified(results)})
	}
	headers := nsbCSVHeaders(compact, scanMode)
	csvRows := nsbCSVRows(results, hasSpeed, compact, scanMode)
	session.sendWSMessage("nsb_csv_complete", nsbCSVCompletePayload{Headers: headers, Rows: csvRows, File: outFile, Status: completionStatus, Message: completionMessage, QualifiedCount: countNSBQualified(results), SkipAutoUpload: true})
	session.sendWSMessage("log", fmt.Sprintf("真连接测试完成，结果文件: %s", outFile))
}

func runNSBSpeedBatch(ctx context.Context, session *appSession, rows []nsbScanMessage, maxWorkers int, speedURL string, enableTLS bool, speedMin float64, speedLimit int, skipTested bool, compact bool) {
	if speedLimit <= 0 {
		session.sendWSMessage("log", "非标批量测速已关闭（测速上限 0）")
		session.sendWSMessage("nsb_speed_complete", map[string]interface{}{"qualified": 0, "limit": speedLimit, "rateLimited": false})
		return
	}
	if speedMin <= 0 {
		speedMin = 0.1
	}
	if maxWorkers <= 0 {
		maxWorkers = 1
	}

	results := make([]iptestResult, 0, len(rows))
	for _, row := range rows {
		res, ok := nsbMessageToResult(row)
		if !ok {
			continue
		}
		status := getNSBSpeedStatus(res.speedText, speedMin)
		if skipTested && status != "untested" {
			continue
		}
		results = append(results, res)
	}

	if len(results) == 0 {
		if skipTested {
			session.sendWSMessage("log", "没有未测速的非标结果，跳过继续测速")
		} else {
			session.sendWSMessage("log", "没有可测速的非标结果")
		}
		session.sendWSMessage("nsb_speed_complete", map[string]interface{}{"qualified": 0, "limit": speedLimit, "rateLimited": false})
		return
	}

	sortNSBResults(results, 0)
	session.sendWSMessage("log", fmt.Sprintf("开始非标测速：%d 条记录，线程数=%d，目标上限=%d，测速阈值=%.2fMB/s", len(results), maxWorkers, speedLimit, speedMin))
	reportNSBProgress(session, "speed", 0, speedLimit, "测速中")
	speedCanceled, rateLimited := runNSBSpeedWorkers(ctx, results, maxWorkers, speedLimit, speedMin, func(tested, qualified int) {
		reportNSBProgress(session, "speed", min(qualified, speedLimit), speedLimit, "测速中")
	}, func(idx int, speedErr string) {
		res := &results[idx]
		session.sendWSMessage("nsb_scan_result", res.toNSBLiveMessage(res.speedText, compact))
	}, func(workCtx context.Context, idx int) (float64, string) {
		res := &results[idx]
		return runNSBTargetDownloadSpeed(workCtx, res.ipAddr, res.port, resolveNSBRowTLS(res.visitScheme, enableTLS), speedURL)
	})

	if rateLimited {
		session.sendWSMessage("log", speedRateLimitMessage)
	}
	qualifiedCount := countNSBQualified(results)
	if speedCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", "非标批量测速已终止")
		return
	}
	totalQualified := countNSBTotalQualified(rows, results, speedMin)
	if rateLimited {
		session.sendWSMessage("log", fmt.Sprintf("非标批量测速已因速率限制停止，达标 %d/%d，总达标 %d", qualifiedCount, speedLimit, totalQualified))
	} else {
		session.sendWSMessage("log", fmt.Sprintf("非标批量测速完成，达标 %d/%d，总达标 %d", qualifiedCount, speedLimit, totalQualified))
	}
	session.sendWSMessage("nsb_speed_complete", map[string]interface{}{"qualified": qualifiedCount, "totalQualified": totalQualified, "limit": speedLimit, "rateLimited": rateLimited})
}

func countNSBTotalQualified(rows []nsbScanMessage, updated []iptestResult, speedMin float64) int {
	updatedSpeed := make(map[string]string, len(updated))
	for _, result := range updated {
		updatedSpeed[result.ipAddr+":"+strconv.Itoa(result.port)] = result.speedText
	}
	count := 0
	for _, row := range rows {
		key := strings.TrimSpace(row.IP) + ":" + strings.TrimSpace(row.Port)
		speedText := row.Speed
		if speed, ok := updatedSpeed[key]; ok {
			speedText = speed
		}
		if getNSBSpeedStatus(speedText, speedMin) == "qualified" {
			count++
		}
	}
	return count
}

func nsbMessageToResult(row nsbScanMessage) (iptestResult, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(row.Port))
	if err != nil || port <= 0 || strings.TrimSpace(row.IP) == "" {
		return iptestResult{}, false
	}
	return iptestResult{
		ipAddr:        strings.TrimSpace(row.IP),
		port:          port,
		dataCenter:    row.DC,
		locCode:       row.Loc,
		region:        row.Region,
		city:          row.City,
		latency:       row.Latency,
		realDelay:     row.RealDelay,
		realDelayMs:   row.RealDelayMs,
		realDelayErr:  row.RealDelayErr,
		tcpDuration:   parseLatencyDuration(row.Latency),
		lossRate:      parsePercent(row.LossRate),
		outboundIP:    row.OutboundIP,
		ipType:        row.IPType,
		asnNumber:     row.ASNNumber,
		asnOrg:        row.ASNOrg,
		visitScheme:   firstNonEmpty(row.VisitScheme, mapBoolTLS(row.TLS)),
		tlsVersion:    row.TLSVersion,
		sni:           row.SNI,
		httpVersion:   row.HTTPVersion,
		warp:          row.Warp,
		gateway:       row.Gateway,
		rbi:           row.RBI,
		kex:           row.Kex,
		timestamp:     row.Timestamp,
		speedText:     row.Speed,
		originalInput: row.OriginalInput,
	}, true
}

func parseLatencyDuration(value string) time.Duration {
	trimmed := strings.TrimSpace(strings.ToLower(value))
	trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, "ms"))
	if trimmed == "" || trimmed == "-" {
		return time.Duration(1<<62 - 1)
	}
	ms, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || ms < 0 {
		return time.Duration(1<<62 - 1)
	}
	return time.Duration(ms * float64(time.Millisecond))
}

func parsePercent(value string) float64 {
	percent, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(value), "%"), 64)
	if err != nil {
		return 0
	}
	return percent / 100
}

func mapBoolTLS(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "true") {
		return "https"
	}
	return "http"
}

func getNSBSpeedStatus(value string, speedMin float64) string {
	text := strings.TrimSpace(value)
	if text == "" || text == "-" || text == "未测速" {
		return "untested"
	}
	if strings.HasPrefix(text, "测速失败") || text == "0MB/s" {
		return "unqualified"
	}
	if strings.Contains(text, "MB/s") {
		speed, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(text, "MB/s")), 64)
		if err == nil && speed >= speedMin {
			return "qualified"
		}
	}
	return "unqualified"
}

func countNSBQualified(results []iptestResult) int {
	count := 0
	for i := range results {
		if results[i].speedTested && results[i].speedText == "" {
			results[i].speedText = fmt.Sprintf("%.2fMB/s", results[i].downloadSpeed/1024)
		}
		if results[i].speedQualified {
			count++
		}
	}
	return count
}

func runNSBSpeedWorkers(ctx context.Context, results []iptestResult, maxWorkers, targetQualified int, speedMin float64, onProgress func(tested, qualified int), onResult func(idx int, speedErr string), work func(ctx context.Context, idx int) (float64, string)) (bool, bool) {
	if len(results) == 0 {
		return false, false
	}
	if maxWorkers <= 0 {
		maxWorkers = 1
	}
	if targetQualified <= 0 {
		return false, false
	}

	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	type speedDone struct {
		idx int
		err string
	}
	jobs := make(chan int)
	done := make(chan speedDone, maxWorkers)
	var wg sync.WaitGroup
	worker := func() {
		defer wg.Done()
		for idx := range jobs {
			select {
			case <-workerCtx.Done():
				return
			default:
			}
			speed, speedErr := work(workerCtx, idx)
			select {
			case <-workerCtx.Done():
				return
			default:
			}
			results[idx].downloadSpeed = speed
			results[idx].speedTested = true
			if speedErr != "" {
				results[idx].speedQualified = false
				if isSpeedRateLimited(speedErr) {
					results[idx].speedText = speedErr
				} else if speedErr == "0MB/s" {
					results[idx].speedText = "0MB/s"
				} else {
					results[idx].speedText = "测速失败"
				}
			} else {
				results[idx].speedText = fmt.Sprintf("%.2fMB/s", speed/1024)
				results[idx].speedQualified = speed/1024 >= speedMin
			}
			select {
			case done <- speedDone{idx: idx, err: speedErr}:
			case <-workerCtx.Done():
				return
			}
		}
	}

	workers := min(maxWorkers, len(results))
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go worker()
	}

	next := 0
	inFlight := 0
	completed := 0
	qualified := 0
	consecutiveRateLimited := 0
	rateLimited := false
	shouldSend := func() bool {
		return next < len(results) && qualified+inFlight < targetQualified
	}

	for shouldSend() || inFlight > 0 {
		var jobCh chan int
		if shouldSend() {
			jobCh = jobs
		}
		select {
		case <-ctx.Done():
			cancelWorkers()
			close(jobs)
			wg.Wait()
			return true, false
		case item := <-done:
			inFlight--
			completed++
			if results[item.idx].speedQualified {
				qualified++
			}
			if isSpeedRateLimited(item.err) {
				consecutiveRateLimited++
			} else {
				consecutiveRateLimited = 0
			}
			if onResult != nil {
				onResult(item.idx, item.err)
			}
			if onProgress != nil {
				onProgress(completed, qualified)
			}
			if consecutiveRateLimited >= 3 {
				rateLimited = true
				cancelWorkers()
				close(jobs)
				wg.Wait()
				return ctx.Err() != nil, true
			}
		case jobCh <- next:
			next++
			inFlight++
		}
	}
	close(jobs)
	wg.Wait()
	return ctx.Err() != nil, rateLimited
}

func scanModeLabel(scanMode string) string {
	if scanMode == scanModeHTTPing {
		return "HTTPing"
	}
	return "TCPing"
}

// nsbResultScanModeLabel 返回该行结果实际使用的测量方式。
// 域名条目不受扫描方式选项影响，固定按 HTTP 探测 /cdn-cgi/trace（3 次取最小值），因此统一标记为 HTTPing。
func nsbResultScanModeLabel(res iptestResult, scanMode string) string {
	if isDomainNSBOriginalInput(res.ipAddr) || isDomainNSBOriginalInput(res.originalInput) {
		return "HTTPing"
	}
	return scanModeLabel(scanMode)
}

func writeNSBCSV(outFile string, results []iptestResult, speedTest int, compact bool, scanMode string) error {
	outFile = safeFilename(outFile)
	file, err := os.Create(outFile)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := writeUTF8BOM(file); err != nil {
		os.Remove(outFile)
		return err
	}

	writer := csv.NewWriter(file)
	defer writer.Flush()

	if err := writer.Write(nsbCSVHeaders(compact, scanMode)); err != nil {
		return err
	}

	for _, res := range results {
		if err := writer.Write(nsbCSVRow(res, speedTest > 0, compact, scanMode)); err != nil {
			return err
		}
	}

	return nil
}

func nsbCSVRows(results []iptestResult, includeSpeed bool, compact bool, scanMode string) [][]string {
	rows := make([][]string, 0, len(results))
	for _, res := range results {
		rows = append(rows, nsbCSVRow(res, includeSpeed, compact, scanMode))
	}
	return rows
}

func nsbCSVHeaders(compact bool, scanMode string) []string {
	if compact {
		return []string{"IP地址", "端口号", "TLS", "丢包率", "扫描方式", "网络延迟", "真连接延迟", "下载速度", "出站IP", "IP类型", "原始输入", "数据中心", "源IP位置", "地区", "城市", "ASN号码", "ASN组织"}
	}
	headers := []string{"IP地址", "端口号", "TLS", "丢包率", "扫描方式", "网络延迟", "真连接延迟", "下载速度", "出站IP", "IP类型", "原始输入", "数据中心", "源IP位置", "地区", "城市", "ASN号码", "ASN组织"}
	headers = append(headers, "访问协议", "TLS版本", "SNI", "HTTP版本", "WARP", "Gateway", "RBI", "密钥交换", "时间戳")
	return headers
}

func nsbCSVRow(res iptestResult, includeSpeed bool, compact bool, scanMode string) []string {
	speed := "-"
	if includeSpeed {
		speed = res.speedText
		if strings.TrimSpace(speed) == "" {
			if res.speedTested {
				speed = fmt.Sprintf("%.2fMB/s", res.downloadSpeed/1024)
			} else {
				speed = "未测速"
			}
		}
	}
	realDelay := fallbackDash(res.realDelay)
	if compact {
		return []string{
			res.ipAddr,
			strconv.Itoa(res.port),
			strconv.FormatBool(res.visitScheme == "https"),
			fmt.Sprintf("%.0f%%", res.lossRate*100),
			nsbResultScanModeLabel(res, scanMode),
			res.latency,
			realDelay,
			speed,
			res.outboundIP,
			res.ipType,
			res.originalInput,
			res.dataCenter,
			res.locCode,
			res.region,
			res.city,
			fallbackDash(res.asnNumber),
			fallbackDash(res.asnOrg),
		}
	}
	row := []string{
		res.ipAddr,
		strconv.Itoa(res.port),
		strconv.FormatBool(res.visitScheme == "https"),
		fmt.Sprintf("%.0f%%", res.lossRate*100),
		nsbResultScanModeLabel(res, scanMode),
		res.latency,
		realDelay,
		speed,
		res.outboundIP,
		res.ipType,
		res.originalInput,
		res.dataCenter,
		res.locCode,
		res.region,
		res.city,
		fallbackDash(res.asnNumber),
		fallbackDash(res.asnOrg),
	}
	row = append(row,
		res.visitScheme,
		res.tlsVersion,
		res.sni,
		res.httpVersion,
		res.warp,
		res.gateway,
		res.rbi,
		res.kex,
		res.timestamp,
	)
	return row
}

func fallbackDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func sortedNSBFailures(failures []nsbFailureRecord) []nsbFailureRecord {
	next := append([]nsbFailureRecord(nil), failures...)
	sort.SliceStable(next, func(i, j int) bool {
		if next[i].index == next[j].index {
			return next[i].phase < next[j].phase
		}
		return next[i].index < next[j].index
	})
	return next
}

func formatHTTPFailureDetail(status string, body []byte) string {
	bodyText := sanitizeErrorText(string(body), 500)
	if bodyText == "" {
		return status
	}
	return status + " | 响应: " + bodyText
}

func sanitizeErrorText(text string, maxLen int) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	text = strings.ReplaceAll(text, "\r", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	text = strings.Join(strings.Fields(text), " ")
	if maxLen > 0 && len(text) > maxLen {
		return text[:maxLen] + "..."
	}
	return text
}
