package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// 下列密文由网页同款算法 (crypto-js DES-CBC, key 前 8 字节, iv "00000000", PKCS7) 生成，用于锁定实现一致性。
const (
	vps789TestTokenPlain  = "1761931600000"
	vps789TestTokenCipher = "2c21c6a45c77005d814e5718827871f9"
	vps789TestPlainJSON   = `{"code":0,"message":"true","count":0,"data":{}}`
	vps789TestJSONCipher  = "2f39e55592882bab3a398e2747435f011827eb7028534b96385c7500d1ad1ad9f3978842203566af8b7e68d061d1174e"
)

func TestVPS789DESKnownVectors(t *testing.T) {
	if got, err := vps789DESEncrypt([]byte(vps789TestTokenPlain), vps789CFMonitorTokenKey); err != nil || got != vps789TestTokenCipher {
		t.Fatalf("token encrypt mismatch: got %q err=%v", got, err)
	}
	if got, err := vps789DESEncrypt([]byte(vps789TestPlainJSON), vps789CFMonitorResponseKey); err != nil || got != vps789TestJSONCipher {
		t.Fatalf("response encrypt mismatch: got %q err=%v", got, err)
	}
	plain, err := vps789DESDecrypt(vps789TestJSONCipher, vps789CFMonitorResponseKey)
	if err != nil || string(plain) != vps789TestPlainJSON {
		t.Fatalf("response decrypt mismatch: got %q err=%v", plain, err)
	}
	if _, err := vps789DESDecrypt("0011223344556677", vps789CFMonitorResponseKey); err == nil {
		t.Fatal("garbage ciphertext should fail padding check")
	}
	if _, err := vps789DESDecrypt("zz", vps789CFMonitorResponseKey); err == nil {
		t.Fatal("invalid hex should fail")
	}
	if _, err := vps789DESDecrypt("", vps789CFMonitorResponseKey); err == nil {
		t.Fatal("empty ciphertext should fail")
	}
}

func TestVPS789ParseCFMonitorURL(t *testing.T) {
	cases := []struct {
		raw     string
		ok      bool
		remarks string
		top     int
	}{
		{vps789CFMonitorPresetURL("domain", 20), true, "domain", 20},
		{vps789CFMonitorPresetURL("domain", 100), true, "domain", 100},
		{vps789CFMonitorPresetURL("domain", 0), true, "domain", 0},
		{vps789CFMonitorPresetURL("ip", 100), true, "ip", 100},
		{"https://VPS789.com/public/cfMonitorList?remarks=DOMAIN&top=5", true, "domain", 5},
		{"https://vps789.com/public/cfMonitorList", true, "", 0},
		{"https://vps789.com/public/cfMonitorList?top=1001", false, "", 0},
		{"https://vps789.com/public/cfMonitorList?top=abc", false, "", 0},
		{"https://vps789.com/public/cfMonitorList?remarks=cname", false, "", 0},
		{"https://vps789.com/public/cfMonitorListX", false, "", 0},
		{"https://vps789.com.evil.example/public/cfMonitorList?remarks=domain", false, "", 0},
		{"https://vps789.com/public/sum/cfIpTop20", false, "", 0},
		{"https://bestcf.tools12345.com/vps789/top100.txt", false, "", 0},
		{"ftp://vps789.com/public/cfMonitorList?remarks=domain", false, "", 0},
	}
	for _, tc := range cases {
		query, ok := parseVPS789CFMonitorURL(tc.raw)
		if ok != tc.ok || query.Remarks != tc.remarks || query.Top != tc.top {
			t.Fatalf("parseVPS789CFMonitorURL(%q) = %+v, %v; want {%s %d} %v", tc.raw, query, ok, tc.remarks, tc.top, tc.ok)
		}
	}
	if vps789CFMonitorPresetURL("domain", 20) != "https://vps789.com/public/cfMonitorList?remarks=domain&top=20" {
		t.Fatalf("unexpected preset URL: %s", vps789CFMonitorPresetURL("domain", 20))
	}
	if vps789CFMonitorPresetURL("domain", 0) != "https://vps789.com/public/cfMonitorList?remarks=domain" {
		t.Fatalf("unexpected preset URL: %s", vps789CFMonitorPresetURL("domain", 0))
	}
}

func TestVPS789PresetsResolveToCFMonitorURLs(t *testing.T) {
	want := map[string]string{
		"vps789-web-top20":     "https://vps789.com/public/cfMonitorList?remarks=domain&top=20",
		"vps789-web-top100":    "https://vps789.com/public/cfMonitorList?remarks=domain&top=100",
		"vps789-web-all":       "https://vps789.com/public/cfMonitorList?remarks=domain",
		"vps789-web-ip-top100": "https://vps789.com/public/cfMonitorList?remarks=ip&top=100",
	}
	for key, url := range want {
		resolved, label := resolveNSBSourceURL(key)
		if resolved != url || label == "" {
			t.Fatalf("resolveNSBSourceURL(%s) = %q, %q", key, resolved, label)
		}
		if _, ok := parseVPS789CFMonitorURL(resolved); !ok {
			t.Fatalf("preset %s did not parse as cfMonitorList URL: %s", key, resolved)
		}
		// 不应被当作 GitHub 源追加镜像
		if candidates := nsbSourceCandidateURLs(resolved); len(candidates) != 1 || candidates[0] != resolved {
			t.Fatalf("cfMonitorList URL should have no mirrors: %v", candidates)
		}
	}
	// 旧的第三方镜像预设保持不变
	if _, label := resolveNSBSourceURL("vps789-top100"); label == "" {
		t.Fatal("legacy mirror preset should still resolve")
	}
}

type vps789TestTransport struct {
	requests  []*http.Request
	bodies    []string
	responder func(r *http.Request, body string) (string, int)
}

func (tr *vps789TestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	tr.bodies = append(tr.bodies, string(body))
	tr.requests = append(tr.requests, r)
	payload, status := tr.responder(r, string(body))
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(payload)),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func vps789TestEncryptPage(rows []map[string]interface{}, total int) string {
	page, _ := json.Marshal(map[string]interface{}{"content": rows, "totalElements": total, "number": 0, "size": 200})
	cipher, _ := vps789DESEncrypt(page, vps789CFMonitorResponseKey)
	envelope, _ := json.Marshal(map[string]interface{}{"code": 0, "message": cipher, "count": 0})
	return string(envelope)
}

func vps789TestRow(host string, port interface{}, score int) map[string]interface{} {
	return map[string]interface{}{"ip": host, "pingPort": port, "cfCnamescore": score, "remarks": "domain"}
}

func TestVPS789FetchContentWithClientPagesAndTop(t *testing.T) {
	// 两页：第一页 200 条 + 第二页 57 条 = 257 条，验证分页、排序保持与 top 截断
	pages := make([][]map[string]interface{}, 2)
	for i := 0; i < 200; i++ {
		pages[0] = append(pages[0], vps789TestRow(fmt.Sprintf("p1-%03d.example.com", i), 443, 92-i%10))
	}
	for i := 0; i < 57; i++ {
		pages[1] = append(pages[1], vps789TestRow(fmt.Sprintf("p2-%03d.example.com", i), nil, 20))
	}
	tr := &vps789TestTransport{}
	tr.responder = func(r *http.Request, body string) (string, int) {
		if r.Method != http.MethodPost || r.URL.Path != vps789CFMonitorPath {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		if r.Header.Get("token") == "" || r.Header.Get("Content-Type") == "" {
			t.Fatal("missing token/content-type headers")
		}
		var payload struct {
			Criteria map[string]map[string]string `json:"criteria"`
			Page     struct {
				Number int      `json:"number"`
				Size   int      `json:"size"`
				Sort   []string `json:"sort"`
			} `json:"page"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("bad payload %s: %v", body, err)
		}
		if payload.Criteria["remarks"]["contains"] != "domain" || payload.Page.Size != vps789CFMonitorPageSize || payload.Page.Number < 1 {
			t.Fatalf("unexpected payload: %s", body)
		}
		if payload.Page.Number <= len(pages) {
			return vps789TestEncryptPage(pages[payload.Page.Number-1], 257), 200
		}
		return `{"code":-1,"message":"服务器处理失败"}`, 200
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	content, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 0}, client)
	if err != nil {
		t.Fatalf("fetch all: %v", err)
	}
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	if len(lines) != 257 || len(tr.bodies) != 2 {
		t.Fatalf("want 257 lines from 2 pages, got %d lines / %d requests", len(lines), len(tr.bodies))
	}
	if lines[0] != "p1-000.example.com:443#VPS789 TOP1 评分92" {
		t.Fatalf("unexpected first line: %s", lines[0])
	}
	if lines[256] != "p2-056.example.com:443#VPS789 TOP257 评分20" {
		t.Fatalf("unexpected last line: %s", lines[256])
	}
	// 评分顺序应保持接口顺序（第 1 条与第 11 条同分，排序在服务端完成，这里原样输出）
	entries, cidrs, _ := parseNSBInputsWithCIDRLimit(content, 443, defaultNSBCIDRSampleLimit)
	if len(entries) != 257 || cidrs != 0 {
		t.Fatalf("parser extracted %d entries (%d cidrs)", len(entries), cidrs)
	}
	if entries[0].host != "p1-000.example.com" || entries[0].port != 443 || entries[256].host != "p2-056.example.com" {
		t.Fatalf("unexpected parsed entries: %+v %+v", entries[0], entries[256])
	}

	// top=100：只请求一次、只输出 100 条
	tr.bodies, tr.requests = nil, nil
	content, err = fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 100}, client)
	if err != nil {
		t.Fatalf("fetch top100: %v", err)
	}
	lines = strings.Split(strings.TrimRight(content, "\n"), "\n")
	if len(lines) != 100 || len(tr.bodies) != 1 {
		t.Fatalf("want 100 lines from 1 request, got %d lines / %d requests", len(lines), len(tr.bodies))
	}
	if lines[99] != "p1-099.example.com:443#VPS789 TOP100 评分83" {
		t.Fatalf("unexpected line 100: %s", lines[99])
	}
}

func TestVPS789FetchContentWithClientErrors(t *testing.T) {
	// 首页即失败 → 返回错误
	tr := &vps789TestTransport{responder: func(r *http.Request, body string) (string, int) {
		return `{"code":-1,"message":"服务器处理失败"}`, 200
	}}
	client := &http.Client{Transport: tr}
	if _, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); err == nil {
		t.Fatal("first page failure should surface an error")
	}
	// 密钥不匹配导致解密失败 → 错误
	tr.responder = func(r *http.Request, body string) (string, int) {
		envelope, _ := json.Marshal(map[string]interface{}{"code": 0, "message": "0011223344556677"})
		return string(envelope), 200
	}
	if _, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); err == nil {
		t.Fatal("bad ciphertext should surface an error")
	}
	// 空列表 → 错误
	tr.responder = func(r *http.Request, body string) (string, int) {
		return vps789TestEncryptPage(nil, 0), 200
	}
	if _, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); err == nil {
		t.Fatal("empty list should surface an error")
	}
	// HTTP 5xx → 错误
	tr.responder = func(r *http.Request, body string) (string, int) {
		return "boom", http.StatusBadGateway
	}
	if _, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); err == nil {
		t.Fatal("HTTP error should surface an error")
	}
	// 缺少 code → 错误
	tr.responder = func(r *http.Request, body string) (string, int) {
		return `{"message":"true"}`, 200
	}
	if _, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); err == nil {
		t.Fatal("missing code should surface an error")
	}
	// 后续分页失败时保留首页条目
	tr.responder = func(r *http.Request, body string) (string, int) {
		if strings.Contains(body, `"number":2`) {
			return `{"code":-1,"message":"服务器处理失败"}`, 200
		}
		rows := make([]map[string]interface{}, 0, vps789CFMonitorPageSize)
		for i := 0; i < vps789CFMonitorPageSize; i++ {
			rows = append(rows, vps789TestRow(fmt.Sprintf("a-%03d.example.com", i), 443, 50))
		}
		return vps789TestEncryptPage(rows, 400), 200
	}
	content, err := fetchVPS789CFMonitorContentWithClient(context.Background(), vps789CFMonitorQuery{Remarks: "domain", Top: 0}, client)
	if err != nil {
		t.Fatalf("later page failure should keep earlier rows: %v", err)
	}
	if lines := strings.Split(strings.TrimRight(content, "\n"), "\n"); len(lines) != vps789CFMonitorPageSize {
		t.Fatalf("want %d lines after later page failure, got %d", vps789CFMonitorPageSize, len(lines))
	}
	// 取消上下文
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fetchVPS789CFMonitorContentWithClient(ctx, vps789CFMonitorQuery{Remarks: "domain", Top: 20}, client); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context should return context.Canceled, got %v", err)
	}
}

func TestVPS789ParseCFMonitorPageLenient(t *testing.T) {
	plain := `{"content":[{"ip":" www.wto.org ","pingPort":"8443","cfCnamescore":"92.5"},{"ip":"cloudflare.182682.xyz","pingPort":null},{"ip":""},{"ip":"104.18.32.213","cfCnamescore":null}],"totalElements":4}`
	items, total, err := parseVPS789CFMonitorPage(plain)
	if err != nil || total != 4 || len(items) != 3 {
		t.Fatalf("parseCFMonitorPage = %+v %d %v", items, total, err)
	}
	want := []vps789CFMonitorItem{
		{Host: "www.wto.org", Port: 8443, Score: 92},
		{Host: "cloudflare.182682.xyz", Port: 443, Score: 0},
		{Host: "104.18.32.213", Port: 443, Score: 0},
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("item %d = %+v, want %+v", i, items[i], want[i])
		}
	}
	lines := formatVPS789CFMonitorLines(items)
	if lines[0] != "www.wto.org:8443#VPS789 TOP1 评分92" {
		t.Fatalf("unexpected line: %s", lines[0])
	}
	entries, _, _ := parseNSBInputsWithCIDRLimit(strings.Join(lines, "\n"), 80, defaultNSBCIDRSampleLimit)
	if len(entries) != 3 || entries[0].host != "www.wto.org" || entries[0].port != 8443 || entries[1].port != 443 || entries[2].port != 443 {
		t.Fatalf("unexpected parsed entries: %+v", entries)
	}
	if _, _, err := parseVPS789CFMonitorPage("not json"); err == nil {
		t.Fatal("invalid page JSON should fail")
	}
}

func TestVPS789FormatLinesIPv6AndParser(t *testing.T) {
	lines := formatVPS789CFMonitorLines([]vps789CFMonitorItem{
		{Host: "2606:4700::6810:20d5", Port: 443, Score: 90},
		{Host: "[2606:4700::6810:20d6]", Port: 8443, Score: 80},
		{Host: "104.18.32.213", Port: 443, Score: 92},
	})
	want := []string{
		"[2606:4700::6810:20d5]:443#VPS789 TOP1 评分90",
		"[2606:4700::6810:20d6]:8443#VPS789 TOP2 评分80",
		"104.18.32.213:443#VPS789 TOP3 评分92",
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
	entries, _, _ := parseNSBInputsWithCIDRLimit(strings.Join(lines, "\n"), 80, defaultNSBCIDRSampleLimit)
	if len(entries) != 3 {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if entries[0].host != "2606:4700::6810:20d5" || entries[0].port != 443 || entries[1].port != 8443 || entries[2].host != "104.18.32.213" {
		t.Fatalf("unexpected parsed hosts/ports: %+v", entries)
	}
}
