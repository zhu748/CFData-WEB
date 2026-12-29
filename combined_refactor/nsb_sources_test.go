package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func TestNSBSourceCandidateURLsAndFallback(t *testing.T) {
	rawURL := "https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/main/cf_domains.txt"
	candidates := nsbSourceCandidateURLs(rawURL)
	if len(candidates) != 4 {
		t.Fatalf("expected 4 candidates for raw.githubusercontent.com, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != rawURL {
		t.Fatalf("expected direct URL first, got %s", candidates[0])
	}
	if candidates[1] != "https://jsd.onmicrosoft.cn/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt" {
		t.Fatalf("unexpected jsd mirror: %s", candidates[1])
	}
	if candidates[2] != "https://fastly.jsdelivr.net/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt" {
		t.Fatalf("unexpected fastly mirror: %s", candidates[2])
	}
	if candidates[3] != "https://gh-proxy.com/"+rawURL {
		t.Fatalf("unexpected gh-proxy mirror: %s", candidates[3])
	}

	refsURL := "https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/refs/heads/main/cf_domains.txt"
	refCandidates := nsbSourceCandidateURLs(refsURL)
	if len(refCandidates) != 4 || refCandidates[1] != "https://jsd.onmicrosoft.cn/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt" {
		t.Fatalf("unexpected refs/heads candidates: %v", refCandidates)
	}

	nonGH := "https://bestcf.tools12345.com/vps789/top100.txt"
	if got := nsbSourceCandidateURLs(nonGH); len(got) != 1 || got[0] != nonGH {
		t.Fatalf("non-GitHub URL should not add mirrors: %v", got)
	}

	var attempts []string
	var fallbacks []string
	content, used, err := fetchNSBSourceCandidates(context.Background(), candidates, func(_ context.Context, u string) (string, error) {
		attempts = append(attempts, u)
		switch u {
		case candidates[0]:
			return "", errors.New("connection reset by peer")
		case candidates[1]:
			return "<!DOCTYPE html><html>error</html>", nil
		case candidates[2]:
			return "skk.moe\n", nil
		default:
			return "", errors.New("unexpected")
		}
	}, func(nextURL string, _ error) {
		fallbacks = append(fallbacks, nextURL)
	})
	if err != nil {
		t.Fatalf("expected mirror fallback success, got err: %v", err)
	}
	if used != candidates[2] || content != "skk.moe\n" {
		t.Fatalf("unexpected result: used=%s content=%q", used, content)
	}
	if len(attempts) != 3 || len(fallbacks) != 2 {
		t.Fatalf("unexpected attempt/fallback counts: attempts=%v fallbacks=%v", attempts, fallbacks)
	}
}

func TestNSBDomainPrimaryTargetAndCLIExport(t *testing.T) {
	cases := []struct {
		ip       string
		origin   string
		isDomain bool
		wantHost string
	}{
		{"104.16.132.229", "skk.moe", true, "skk.moe"},
		{"172.64.154.204", "test.cloudflare.182682.xyz", true, "test.cloudflare.182682.xyz"},
		{"104.16.0.12", "104.16.0.0/24", false, "104.16.0.12"},
		{"2606:4700::1", "2606:4700::/48", false, "2606:4700::1"},
		{"2606:4700::1", "2606:4700::1", false, "2606:4700::1"},
		{"1.1.1.1", "-", false, "1.1.1.1"},
		{"1.1.1.1", "", false, "1.1.1.1"},
	}
	for _, tc := range cases {
		if got := isDomainNSBOriginalInput(tc.origin); got != tc.isDomain {
			t.Fatalf("isDomainNSBOriginalInput(%q) = %v, want %v", tc.origin, got, tc.isDomain)
		}
		if got := nsbPrimaryTargetHost(tc.ip, tc.origin); got != tc.wantHost {
			t.Fatalf("nsbPrimaryTargetHost(%q, %q) = %q, want %q", tc.ip, tc.origin, got, tc.wantHost)
		}
	}

	rows := nsbPayloadRows(
		[]string{"IP地址", "端口号", "原始输入", "数据中心", "源IP位置"},
		[][]string{
			{"104.16.132.229", "443", "skk.moe", "HKG", "CN"},
			{"104.16.0.12", "443", "104.16.0.0/24", "SJC", "US"},
		},
	)
	if rows[0]["ipport"] != "skk.moe:443" {
		t.Fatalf("expected domain ipport, got %q", rows[0]["ipport"])
	}
	if rows[1]["ipport"] != "104.16.0.12:443" {
		t.Fatalf("expected IP ipport for CIDR, got %q", rows[1]["ipport"])
	}
	txt, err := formatCLIResults(rows, cliExportConfig{Format: "txt", Fields: "ipport,dc,loc", Separator: "-", V6Bracket: true})
	if err != nil {
		t.Fatalf("formatCLIResults error: %v", err)
	}
	wantTXT := "skk.moe:443#HKG-CN\n104.16.0.12:443#SJC-US\n"
	if txt != wantTXT {
		t.Fatalf("unexpected CLI TXT output:\ngot:\n%s\nwant:\n%s", txt, wantTXT)
	}
}

func TestBuildDomainTraceURLAndDirectProbe(t *testing.T) {
	if got := buildDomainTraceURL("https", "skk.moe", 443, 123); got != "https://skk.moe/cdn-cgi/trace?_t=123" {
		t.Fatalf("unexpected default https trace URL: %s", got)
	}
	if got := buildDomainTraceURL("https", "skk.moe", 8443, 456); got != "https://skk.moe:8443/cdn-cgi/trace?_t=456" {
		t.Fatalf("unexpected custom https trace URL: %s", got)
	}
	if got := buildDomainTraceURL("http", "skk.moe", 80, 789); got != "http://skk.moe/cdn-cgi/trace?_t=789" {
		t.Fatalf("unexpected default http trace URL: %s", got)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 3 {
			time.Sleep(35 * time.Millisecond)
		}
		if n == 4 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h=skk.moe\nip=1.2.3.4\ncolo=HKG\nloc=CN\nvisit_scheme=https\ntls=TLSv1.3\nhttp=http/2\nsni=plaintext\n"))
	}))
	defer srv.Close()

	res, failure := scanNSBEntryDomainWithClient(context.Background(), "skk.moe", 443, "https", func(_ int64) string {
		return srv.URL
	}, srv.Client(), 500, "HKG", 0, "")
	if failure != nil || res == nil {
		t.Fatalf("expected direct domain probe success, res=%+v failure=%+v", res, failure)
	}
	if hits.Load() != 4 {
		t.Fatalf("expected 1 warmup + 3 measure requests = 4 hits, got %d", hits.Load())
	}
	if res.ipAddr != "skk.moe" || res.originalInput != "skk.moe" || res.dataCenter != "HKG" || res.locCode != "CN" {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	if res.outboundIP != "1.2.3.4" || res.ipType != "IPv4" {
		t.Fatalf("unexpected outbound IP metadata: %+v", res)
	}
	// 1 of 3 measure requests returned 500 -> lossRate should be 1/3
	if res.lossRate < 0.30 || res.lossRate > 0.37 {
		t.Fatalf("expected ~0.333 lossRate, got %v", res.lossRate)
	}
	// Min RTT should come from the fast sample, not the 35ms delayed sample
	if res.tcpDuration >= 30*time.Millisecond {
		t.Fatalf("expected min RTT < 30ms, got %v", res.tcpDuration)
	}

	// Host mismatch should fail
	_, mismatchFail := scanNSBEntryDomainWithClient(context.Background(), "other.example.com", 443, "https", func(_ int64) string {
		return srv.URL
	}, srv.Client(), 500, "", 1, "")
	if mismatchFail == nil || mismatchFail.reason != "Trace域名不匹配" {
		t.Fatalf("expected Trace域名不匹配 failure, got %+v", mismatchFail)
	}
}

func TestScanLimitsAndRelinkOffSyncedWithHTML(t *testing.T) {
	if got := clampScanThreads(0); got != 16 {
		t.Fatalf("clampScanThreads(0) = %d, want 16", got)
	}
	if got := clampScanThreads(-5); got != 16 {
		t.Fatalf("clampScanThreads(-5) = %d, want 16", got)
	}
	if got := clampScanThreads(16); got != 16 {
		t.Fatalf("clampScanThreads(16) = %d, want 16", got)
	}
	if got := clampScanThreads(512); got != 512 {
		t.Fatalf("clampScanThreads(512) = %d, want 512", got)
	}
	if got := clampScanThreads(3000); got != 512 {
		t.Fatalf("clampScanThreads(3000) = %d, want 512", got)
	}

	if got := calcNSBCIDRSampleLimit(100); got != 300 {
		t.Fatalf("calcNSBCIDRSampleLimit(100) = %d, want 300", got)
	}
	if got := calcNSBCIDRSampleLimit(512); got != 512 {
		t.Fatalf("calcNSBCIDRSampleLimit(512) = %d, want 512", got)
	}
	if got := calcNSBCIDRSampleLimit(1000); got != 512 {
		t.Fatalf("calcNSBCIDRSampleLimit(1000) = %d, want 512", got)
	}
	if got := calcNSBCIDRSampleLimit(0); got != 512 {
		t.Fatalf("calcNSBCIDRSampleLimit(0) = %d, want 512", got)
	}

	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		`id="officialThreads" type="number" min="1" max="512" value="16"`,
		`id="nsbThreads" type="number" min="1" max="512" value="16"`,
		`id="nsbResultLimit" type="number" min="1" value="512"`,
		`relinkHost: getNSBRelinkHost(),`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing expected snippet: %s", want)
		}
	}
	if strings.Contains(html, "if (followAutoSpeed) return NSB_RELINK_DEFAULT_HOST;") {
		t.Fatal("index.html must not force NSB_RELINK_DEFAULT_HOST when reallink is off")
	}
	if !strings.Contains(html, "speedTestInput.value = '1';") {
		t.Fatal("index.html should default auto speed concurrency to 1")
	}
	if !resolveNSBRowTLS("https", false) || resolveNSBRowTLS("http", true) || !resolveNSBRowTLS("", true) || resolveNSBRowTLS("", false) {
		t.Fatal("resolveNSBRowTLS returned unexpected results")
	}
}
