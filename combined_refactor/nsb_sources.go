package main

import "strings"

type nsbSourcePreset struct {
	Key   string `json:"key"`
	Group string `json:"group"`
	Label string `json:"label"`
	URL   string `json:"url"`
}

// nsbSourcePresets 汇总 edgetunnel 在线优选 IP 库渠道、运营商 CIDR/API 与 CF-Pages-BestCF 优选域名。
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
	// VPS789 官方公开接口与实时镜像
	{
		Key:   "vps789-top20",
		Group: "VPS789 实时优选",
		Label: "VPS789官方Top20",
		URL:   "https://vps789.com/public/sum/cfIpTop20",
	},
	{
		Key:   "vps789-top100",
		Group: "VPS789 实时优选",
		Label: "VPS789域名TOP100",
		URL:   "https://bestcf.tools12345.com/vps789/top100.txt",
	},
	{
		Key:   "vps789-openapi-ip",
		Group: "VPS789 实时优选",
		Label: "VPS789官方三网IP",
		URL:   "https://vps789.com/openApi/cfIpApi",
	},
}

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
