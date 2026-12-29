package main

import (
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestNSBSourcePresetsUniqueAndSyncedWithHTML(t *testing.T) {
	if len(nsbSourcePresets) == 0 {
		t.Fatal("nsbSourcePresets must not be empty")
	}
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	htmlContent := string(htmlBytes)
	selectStart := strings.Index(htmlContent, `id="nsbSourceUrlPreset"`)
	if selectStart < 0 {
		t.Fatal("index.html missing #nsbSourceUrlPreset select")
	}
	selectEnd := strings.Index(htmlContent[selectStart:], "</select>")
	if selectEnd < 0 {
		t.Fatal("index.html #nsbSourceUrlPreset missing closing </select>")
	}
	selectBlock := htmlContent[selectStart : selectStart+selectEnd]

	seenKeys := make(map[string]bool)
	seenURLs := make(map[string]bool)
	for _, preset := range nsbSourcePresets {
		if preset.Key == "" || preset.Group == "" || preset.Label == "" || preset.URL == "" {
			t.Fatalf("preset has empty field: %+v", preset)
		}
		if seenKeys[strings.ToLower(preset.Key)] {
			t.Fatalf("duplicate preset key: %s", preset.Key)
		}
		seenKeys[strings.ToLower(preset.Key)] = true
		if seenURLs[preset.URL] {
			t.Fatalf("duplicate preset URL: %s", preset.URL)
		}
		seenURLs[preset.URL] = true

		parsed, err := url.Parse(preset.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			t.Fatalf("invalid preset URL %q: %v", preset.URL, err)
		}
		expectedOption := `value="` + preset.URL + `">` + preset.Label + `</option>`
		if !strings.Contains(selectBlock, expectedOption) {
			t.Fatalf("index.html #nsbSourceUrlPreset missing option %s", expectedOption)
		}
	}
}

func TestResolveNSBSourceURL(t *testing.T) {
	resolved, label := resolveNSBSourceURL("ET-CMCC-V4")
	if resolved != "https://raw.githubusercontent.com/cmliu/cmliu/main/CF-CIDR/cmcc.txt" || label != "CM移动优选v4" {
		t.Fatalf("unexpected resolution for key: url=%q label=%q", resolved, label)
	}

	resolved, label = resolveNSBSourceURL("https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/main/cf_domains.txt")
	if label != "BestCF官方域名" || resolved == "" {
		t.Fatalf("unexpected resolution for preset URL: url=%q label=%q", resolved, label)
	}

	custom := "https://example.com/custom-ips.txt"
	resolved, label = resolveNSBSourceURL(custom)
	if resolved != custom || label != "" {
		t.Fatalf("unexpected resolution for custom URL: url=%q label=%q", resolved, label)
	}
}

func TestParseNSBInputsWithCIDRAndComments(t *testing.T) {
	input := strings.Join([]string{
		"# AS13335 (CLOUDFLARENET)",
		"# cloudflare.com",
		"// comment.example.com",
		"; another.example.com",
		"173.245.48.0/20",
		"104.16.0.0/24 8443",
		"198.41.128.0/24:2053#CF-Edge",
		"1.1.1.1/32",
		"2400:cb00::/32",
		"[2606:4700::/48]:2083",
		"2606:4700:4700::1111/128",
		"150.230.206.130:443#JP",
		"skk.moe",
		"xn--b6gac.eu.org",
		"s.ee",
	}, "\n")

	entries, cidrCount, sampledCount := parseNSBInputsWithCIDRLimit(input, 443, 60)
	if cidrCount != 7 {
		t.Fatalf("expected 7 CIDR prefixes, got %d", cidrCount)
	}
	if sampledCount < 7 || sampledCount > 60 {
		t.Fatalf("expected sampledCount in [7, 60], got %d", sampledCount)
	}

	found := map[string]bool{}
	seenSingleIPv4 := 0
	seenSingleIPv6 := 0
	for _, entry := range entries {
		found[entry.host] = true
		if entry.host == "cloudflare.com" || entry.host == "comment.example.com" || entry.host == "another.example.com" {
			t.Fatalf("comment line leaked into targets: %+v", entry)
		}
		if entry.originalInput == "1.1.1.1/32" {
			seenSingleIPv4++
			if entry.host != "1.1.1.1" || entry.port != 443 {
				t.Fatalf("unexpected /32 entry: %+v", entry)
			}
		}
		if entry.originalInput == "2606:4700:4700::1111/128" {
			seenSingleIPv6++
			if entry.host != "2606:4700:4700::1111" || entry.port != 443 {
				t.Fatalf("unexpected /128 entry: %+v", entry)
			}
		}
		if strings.Contains(entry.originalInput, "/") {
			addr, err := netip.ParseAddr(entry.host)
			if err != nil {
				t.Fatalf("sampled CIDR host is not a valid IP: %+v (%v)", entry, err)
			}
			prefix, err := netip.ParsePrefix(entry.originalInput)
			if err != nil || !prefix.Contains(addr) {
				t.Fatalf("sampled IP %s not contained in %s", entry.host, entry.originalInput)
			}
			if entry.originalInput == "104.16.0.0/24" && entry.port != 8443 {
				t.Fatalf("expected port 8443 for 104.16.0.0/24, got %+v", entry)
			}
			if entry.originalInput == "198.41.128.0/24" && entry.port != 2053 {
				t.Fatalf("expected port 2053 for 198.41.128.0/24, got %+v", entry)
			}
			if entry.originalInput == "2606:4700::/48" && entry.port != 2083 {
				t.Fatalf("expected port 2083 for 2606:4700::/48, got %+v", entry)
			}
		}
	}

	if seenSingleIPv4 != 1 || seenSingleIPv6 != 1 {
		t.Fatalf("expected single-host CIDRs once each, got v4=%d v6=%d", seenSingleIPv4, seenSingleIPv6)
	}
	for _, want := range []string{"150.230.206.130", "skk.moe", "xn--b6gac.eu.org", "s.ee"} {
		if !found[want] {
			t.Fatalf("expected target %q in parsed entries", want)
		}
	}
}

func TestParseVPS789JSONFormats(t *testing.T) {
	top20 := `{"code":0,"message":"true","data":{"good":[{"ip":"test.cloudflare.182682.xyz"},{"ip":"172.64.154.204"}]}}`
	entries, cidrCount, _ := parseNSBInputsWithCIDRLimit(top20, 443, 64)
	if cidrCount != 0 || len(entries) != 2 {
		t.Fatalf("top20 parsed unexpectedly: len=%d cidr=%d entries=%+v", len(entries), cidrCount, entries)
	}
	if entries[0].host != "test.cloudflare.182682.xyz" || entries[1].host != "172.64.154.204" {
		t.Fatalf("top20 unexpected hosts: %+v", entries)
	}

	cfIPAPI := `{"code":0,"message":"true","data":{"CT":[{"ip":"104.18.46.234"}],"CU":[{"ip":"104.19.211.109"}],"CM":[{"ip":"172.64.145.42"}],"AllAvg":[{"ip":"104.18.46.234"}]}}`
	entries, _, _ = parseNSBInputsWithCIDRLimit(cfIPAPI, 443, 64)
	if len(entries) != 3 {
		t.Fatalf("expected 3 deduplicated entries from cfIpApi, got %d (%+v)", len(entries), entries)
	}
}
