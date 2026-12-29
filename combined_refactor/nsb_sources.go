package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type nsbSourcePreset struct {
	Key   string `json:"key"`
	Group string `json:"group"`
	Label string `json:"label"`
	URL   string `json:"url"`
}

// nsbSourcePresets 汇总 edgetunnel 在线优选 IP 库渠道、运营商 CIDR/API、CF-Pages-BestCF 优选域名与 VPS789 实时源。
var nsbSourcePresets = []nsbSourcePreset{
	// edgetunnel (edt-pages/admin/index.html IP_LIBRARIES)
	{
		Key:   "et-cf-v4",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "CF官方列表v4",
		URL:   "https://api.check.proxyip.cmliussss.net/ips-v4",
	},
	{
		Key:   "et-cf-v6",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "CF官方列表v6",
		URL:   "https://api.check.proxyip.cmliussss.net/ips-v6",
	},
	{
		Key:   "et-cm-v4",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "CM优选列表v4",
		URL:   "https://raw.githubusercontent.com/cmliu/cmliu/main/CF-CIDR.txt",
	},
	{
		Key:   "et-as13335-v4",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "AS13335列表v4",
		URL:   "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/13335/ipv4-aggregated.txt",
	},
	{
		Key:   "et-as13335-v6",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "AS13335列表v6",
		URL:   "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/13335/ipv6-aggregated.txt",
	},
	{
		Key:   "et-as209242-v4",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "AS209242列表v4",
		URL:   "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/209242/ipv4-aggregated.txt",
	},
	{
		Key:   "et-as209242-v6",
		Group: "edgetunnel 在线优选 IP 库",
		Label: "AS209242列表v6",
		URL:   "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/209242/ipv6-aggregated.txt",
	},
	// edgetunnel (_worker.js CF-CIDR 按运营商 + WorkerVless2sub addressesapi)
	{
		Key:   "et-cmcc-v4",
		Group: "edgetunnel 运营商 / API",
		Label: "CM移动优选v4",
		URL:   "https://raw.githubusercontent.com/cmliu/cmliu/main/CF-CIDR/cmcc.txt",
	},
	{
		Key:   "et-cu-v4",
		Group: "edgetunnel 运营商 / API",
		Label: "CM联通优选v4",
		URL:   "https://raw.githubusercontent.com/cmliu/cmliu/main/CF-CIDR/cu.txt",
	},
	{
		Key:   "et-ct-v4",
		Group: "edgetunnel 运营商 / API",
		Label: "CM电信优选v4",
		URL:   "https://raw.githubusercontent.com/cmliu/cmliu/main/CF-CIDR/ct.txt",
	},
	{
		Key:   "et-api",
		Group: "edgetunnel 运营商 / API",
		Label: "CM优选API",
		URL:   "https://raw.githubusercontent.com/cmliu/WorkerVless2sub/main/addressesapi.txt",
	},
	// CF-Pages-BestCF (cmliu/CF-Pages-BestCF cf_domains.txt)
	{
		Key:   "bestcf-domains",
		Group: "BestCF 优选域名",
		Label: "BestCF官方域名",
		URL:   "https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/main/cf_domains.txt",
	},
	// VPS789 官方公开接口与第三方镜像快照
	{
		Key:   "vps789-top20",
		Group: "VPS789 实时优选",
		Label: "VPS789官方Top20",
		URL:   "https://vps789.com/public/sum/cfIpTop20",
	},
	{
		Key:   "vps789-top100",
		Group: "VPS789 实时优选",
		Label: "VPS789域名TOP100(第三方镜像)",
		URL:   "https://bestcf.tools12345.com/vps789/top100.txt",
	},
	{
		Key:   "vps789-openapi-ip",
		Group: "VPS789 实时优选",
		Label: "VPS789官方三网IP",
		URL:   "https://vps789.com/openApi/cfIpApi",
	},
	// VPS789 网页实时列表：与 https://vps789.com/cfip/ 页面展示完全一致（按 cfCnamescore 降序，实时变化）
	{
		Key:   "vps789-web-top20",
		Group: "VPS789 实时优选",
		Label: "VPS789网页域名TOP20",
		URL:   vps789CFMonitorPresetURL("domain", 20),
	},
	{
		Key:   "vps789-web-top100",
		Group: "VPS789 实时优选",
		Label: "VPS789网页域名TOP100",
		URL:   vps789CFMonitorPresetURL("domain", 100),
	},
	{
		Key:   "vps789-web-all",
		Group: "VPS789 实时优选",
		Label: "VPS789网页域名全部",
		URL:   vps789CFMonitorPresetURL("domain", 0),
	},
	{
		Key:   "vps789-web-ip-top100",
		Group: "VPS789 实时优选",
		Label: "VPS789网页IP TOP100",
		URL:   vps789CFMonitorPresetURL("ip", 100),
	},
}

const nsbSourceAttemptTimeout = 10 * time.Second

func resolveNSBSourceURL(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	for _, preset := range nsbSourcePresets {
		if strings.EqualFold(trimmed, preset.Key) || trimmed == preset.URL {
			return preset.URL, preset.Label
		}
	}
	return trimmed, ""
}

func formatNSBSourceDisplay(rawURL, label string) string {
	if label != "" {
		return label + " (" + rawURL + ")"
	}
	return rawURL
}

func nsbSourceCandidateURLs(rawURL string) []string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	candidates := []string{trimmed}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Hostname(), "raw.githubusercontent.com") {
		return candidates
	}
	parts := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(parts) < 4 {
		return candidates
	}
	owner, repo := parts[0], parts[1]
	ref, filePath := parts[2], strings.Join(parts[3:], "/")
	if parts[2] == "refs" && len(parts) >= 6 && (parts[3] == "heads" || parts[3] == "tags") {
		ref = parts[4]
		filePath = strings.Join(parts[5:], "/")
	}
	if owner == "" || repo == "" || ref == "" || filePath == "" {
		return candidates
	}
	candidates = append(candidates,
		fmt.Sprintf("https://jsd.onmicrosoft.cn/gh/%s/%s@%s/%s", owner, repo, ref, filePath),
		fmt.Sprintf("https://fastly.jsdelivr.net/gh/%s/%s@%s/%s", owner, repo, ref, filePath),
		"https://gh-proxy.com/"+trimmed,
	)
	return candidates
}

func isLikelyHTMLBody(content string) bool {
	head := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(content, "\ufeff")))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html")
}

func fetchNSBSourceCandidates(
	ctx context.Context,
	candidates []string,
	fetch func(context.Context, string) (string, error),
	onFallback func(nextURL string, prevErr error),
) (string, string, error) {
	if len(candidates) == 0 {
		return "", "", fmt.Errorf("未提供有效的网络输入地址")
	}
	var lastErr error
	for idx, candidate := range candidates {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if idx > 0 && onFallback != nil {
			onFallback(candidate, lastErr)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, nsbSourceAttemptTimeout)
		content, err := fetch(attemptCtx, candidate)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if len(candidates) > 1 && (strings.TrimSpace(content) == "" || isLikelyHTMLBody(content)) {
			lastErr = fmt.Errorf("返回内容为空或疑似错误页 (%s)", candidate)
			continue
		}
		return content, candidate, nil
	}
	if len(candidates) > 1 {
		return "", "", fmt.Errorf("主源及 %d 个镜像源均获取失败，最后错误: %w", len(candidates)-1, lastErr)
	}
	return "", "", lastErr
}

func getNSBSourceContentViaProxy(
	ctx context.Context,
	targetURL string,
	onFallback func(nextURL string, prevErr error),
) (string, string, error) {
	// VPS789 网页实时列表为加密 POST 接口，无明文镜像可回退，单独处理
	if query, ok := parseVPS789CFMonitorURL(targetURL); ok {
		content, err := fetchVPS789CFMonitorContent(ctx, query)
		return content, targetURL, err
	}
	return fetchNSBSourceCandidates(ctx, nsbSourceCandidateURLs(targetURL), getURLContentViaProxy, onFallback)
}

func isDomainNSBOriginalInput(value string) bool {
	s := strings.TrimSpace(value)
	if s == "" || strings.Contains(s, "/") || strings.Contains(s, ":") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func nsbPrimaryTargetHost(ip, originalInput string) string {
	origin := strings.TrimSpace(originalInput)
	if isDomainNSBOriginalInput(origin) {
		return origin
	}
	return strings.TrimSpace(ip)
}
