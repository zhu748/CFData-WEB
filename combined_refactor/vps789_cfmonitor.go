package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/des"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// VPS789 网页 https://vps789.com/cfip/ 实际使用的数据接口（页面为 Vue SPA，无公开明文列表）。
//
// 前端逻辑（app.js 模块 8ca9/b775/d702/5f87 + chunk-4350c8ba）：
//
//	POST https://vps789.com/public/cfMonitorList
//	body   {"criteria":{"remarks":{"contains":"domain"}},"page":{"number":1,"size":200,"sort":["createdTime,asc"]}}
//	header token = DES-CBC(utf8(timestamp_ms), key=tokenKey 前 8 字节, iv="00000000") 的 hex 密文
//	响应   {"code":0,"message":"<hex>"}，message 为 DES-CBC(JSON, key=responseKey 前 8 字节, iv="00000000") 的 hex 密文
//
// crypto-js 的 DES 仅使用密钥前 64 bit；服务端排序固定以 cfCnamescore 降序为第一优先级，
// 再按 page.sort（默认 createdTime 升序）；页码 number 从 1 开始。评分实时变化，列表顺序随之调整。
const (
	vps789CFMonitorEndpoint     = "https://vps789.com/public/cfMonitorList"
	vps789CFMonitorHost         = "vps789.com"
	vps789CFMonitorPath         = "/public/cfMonitorList"
	vps789CFMonitorPageSize     = 200
	vps789CFMonitorMaxTop       = 1000
	vps789CFMonitorMaxBodyBytes = 32 << 20
	vps789CFMonitorIV           = "00000000"
	// app.js 模块 5f87: ["385f33c","b91484b04a177","828829081ab7"].join("")
	vps789CFMonitorTokenKey = "385f33cb91484b04a177828829081ab7"
	// app.js 模块 5f87: ["125f","33c891484b04677","7828569081a34"].join("")
	vps789CFMonitorResponseKey = "125f33c891484b046777828569081a34"
	vps789CFMonitorUserAgent   = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
	vps789CFMonitorTimeoutSecs = 20
)

// vps789CFMonitorQuery 为预设 URL 中携带的查询参数：Remarks 为 ip/domain（空=不过滤），Top 为取前 N 条（0=全部）。
type vps789CFMonitorQuery struct {
	Remarks string
	Top     int
}

type vps789CFMonitorItem struct {
	Host  string
	Port  int
	Score int
}

// vps789CFMonitorPresetURL 生成内置渠道使用的 URL（同时作为 resolveNSBSourceURL 的匹配键）。
func vps789CFMonitorPresetURL(remarks string, top int) string {
	values := url.Values{}
	if remarks != "" {
		values.Set("remarks", remarks)
	}
	if top > 0 {
		values.Set("top", strconv.Itoa(top))
	}
	encoded := values.Encode()
	if encoded == "" {
		return vps789CFMonitorEndpoint
	}
	return vps789CFMonitorEndpoint + "?" + encoded
}

// parseVPS789CFMonitorURL 识别指向 cfMonitorList 接口的内置渠道 URL。
func parseVPS789CFMonitorURL(rawURL string) (vps789CFMonitorQuery, bool) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return vps789CFMonitorQuery{}, false
	}
	if !strings.EqualFold(parsed.Host, vps789CFMonitorHost) || parsed.Path != vps789CFMonitorPath {
		return vps789CFMonitorQuery{}, false
	}
	query := parsed.Query()
	remarks := strings.ToLower(strings.TrimSpace(query.Get("remarks")))
	if remarks != "" && remarks != "ip" && remarks != "domain" {
		return vps789CFMonitorQuery{}, false
	}
	top := 0
	if raw := strings.TrimSpace(query.Get("top")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > vps789CFMonitorMaxTop {
			return vps789CFMonitorQuery{}, false
		}
		top = n
	}
	return vps789CFMonitorQuery{Remarks: remarks, Top: top}, true
}

func vps789DESCipher(key string) (cipher.Block, error) {
	if len(key) < 8 {
		return nil, errors.New("DES 密钥长度不足")
	}
	// 与 crypto-js 一致：仅使用密钥前 64 bit
	return des.NewCipher([]byte(key[:8]))
}

func vps789DESEncrypt(plain []byte, key string) (string, error) {
	block, err := vps789DESCipher(key)
	if err != nil {
		return "", err
	}
	padLen := 8 - len(plain)%8
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(vps789CFMonitorIV)).CryptBlocks(out, padded)
	return hex.EncodeToString(out), nil
}

func vps789DESDecrypt(rawCipher string, key string) ([]byte, error) {
	data, err := hex.DecodeString(strings.TrimSpace(rawCipher))
	if err != nil {
		return nil, fmt.Errorf("VPS789 密文 hex 解码失败: %w", err)
	}
	if len(data) == 0 || len(data)%des.BlockSize != 0 {
		return nil, errors.New("VPS789 密文长度非法")
	}
	block, err := vps789DESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, []byte(vps789CFMonitorIV)).CryptBlocks(out, data)
	padLen := int(out[len(out)-1])
	if padLen < 1 || padLen > des.BlockSize || padLen > len(out) {
		return nil, errors.New("VPS789 响应解密失败（站点密钥可能已变更）")
	}
	for _, b := range out[len(out)-padLen:] {
		if int(b) != padLen {
			return nil, errors.New("VPS789 响应解密失败（站点密钥可能已变更）")
		}
	}
	return out[:len(out)-padLen], nil
}

func vps789JSONNumber(raw json.RawMessage) (float64, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return 0, false
	}
	value, err := strconv.ParseFloat(strings.Trim(text, `"`), 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func vps789JSONCode(raw json.RawMessage) (int, bool) {
	value, ok := vps789JSONNumber(raw)
	if !ok {
		return 0, false
	}
	return int(value), true
}

func vps789JSONInt(raw json.RawMessage, fallback int) int {
	value, ok := vps789JSONNumber(raw)
	if !ok || value < 1 || value > 65535 {
		return fallback
	}
	return int(value)
}

// postVPS789CFMonitor 发起一次 cfMonitorList 请求并返回解密后的明文 JSON。
func postVPS789CFMonitor(ctx context.Context, client *http.Client, payload []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vps789CFMonitorEndpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	token, err := vps789DESEncrypt([]byte(strconv.FormatInt(time.Now().UnixMilli(), 10)), vps789CFMonitorTokenKey)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("User-Agent", vps789CFMonitorUserAgent)
	req.Header.Set("Origin", "https://"+vps789CFMonitorHost)
	req.Header.Set("Referer", "https://"+vps789CFMonitorHost+"/cfip/")
	req.Header.Set("token", token)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("请求失败: %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, vps789CFMonitorMaxBodyBytes))
	if err != nil {
		return "", err
	}
	var envelope struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return "", fmt.Errorf("VPS789 响应 JSON 解析失败: %w", err)
	}
	code, ok := vps789JSONCode(envelope.Code)
	if !ok {
		return "", errors.New("VPS789 响应缺少 code 字段")
	}
	if code != 0 {
		message := strings.TrimSpace(envelope.Message)
		if message == "" {
			message = "服务器开小差了..."
		}
		return "", fmt.Errorf("VPS789 接口返回错误 code=%d: %s", code, message)
	}
	if strings.TrimSpace(envelope.Message) == "" {
		return "", errors.New("VPS789 响应 message 为空")
	}
	plain, err := vps789DESDecrypt(envelope.Message, vps789CFMonitorResponseKey)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// parseVPS789CFMonitorPage 解析解密后的页面对象，返回条目列表与 totalElements。
func parseVPS789CFMonitorPage(plain string) ([]vps789CFMonitorItem, int, error) {
	var page struct {
		Content []struct {
			IP         string          `json:"ip"`
			PingPort   json.RawMessage `json:"pingPort"`
			CnameScore json.RawMessage `json:"cfCnamescore"`
		} `json:"content"`
		TotalElements int `json:"totalElements"`
	}
	if err := json.Unmarshal([]byte(plain), &page); err != nil {
		return nil, 0, fmt.Errorf("VPS789 页面数据解析失败: %w", err)
	}
	items := make([]vps789CFMonitorItem, 0, len(page.Content))
	for _, row := range page.Content {
		host := strings.TrimSpace(row.IP)
		if host == "" {
			continue
		}
		items = append(items, vps789CFMonitorItem{
			Host:  host,
			Port:  vps789JSONInt(row.PingPort, 443),
			Score: int(vps789JSONNumberOrZero(row.CnameScore)),
		})
	}
	return items, page.TotalElements, nil
}

func vps789JSONNumberOrZero(raw json.RawMessage) float64 {
	value, ok := vps789JSONNumber(raw)
	if !ok {
		return 0
	}
	return value
}

// formatVPS789CFMonitorLines 按接口顺序输出 host:port#备注 行（IPv6 加方括号；备注不含点号，避免被解析为额外目标）。
func formatVPS789CFMonitorLines(items []vps789CFMonitorItem) []string {
	lines := make([]string, 0, len(items))
	for idx, item := range items {
		host := item.Host
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + strings.TrimSuffix(host, "]") + "]"
		}
		lines = append(lines, fmt.Sprintf("%s:%d#VPS789 TOP%d 评分%d", host, item.Port, idx+1, item.Score))
	}
	return lines
}

// fetchVPS789CFMonitorContent 拉取网页实时列表，返回可直接交给 parseNSBInputsWithCIDRLimit 的文本。
func fetchVPS789CFMonitorContent(ctx context.Context, query vps789CFMonitorQuery) (string, error) {
	return fetchVPS789CFMonitorContentWithClient(ctx, query, managementHTTPClient(time.Duration(vps789CFMonitorTimeoutSecs)*time.Second))
}

func fetchVPS789CFMonitorContentWithClient(ctx context.Context, query vps789CFMonitorQuery, client *http.Client) (string, error) {
	limit := query.Top
	if limit <= 0 {
		limit = vps789CFMonitorMaxTop
	}
	items := make([]vps789CFMonitorItem, 0, limit)
	total := 0
	for page := 1; page <= (vps789CFMonitorMaxTop/vps789CFMonitorPageSize)+1; page++ {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		payload, err := vps789CFMonitorPayload(query.Remarks, page)
		if err != nil {
			return "", err
		}
		plain, err := postVPS789CFMonitor(ctx, client, payload)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			// 后续分页失败时保留已获取条目，仅首页失败才视为整体失败
			if len(items) > 0 {
				break
			}
			return "", err
		}
		pageItems, pageTotal, err := parseVPS789CFMonitorPage(plain)
		if err != nil {
			if len(items) > 0 {
				break
			}
			return "", err
		}
		total = pageTotal
		if len(pageItems) == 0 {
			break
		}
		items = append(items, pageItems...)
		if len(items) >= limit || (total > 0 && len(items) >= total) || len(pageItems) < vps789CFMonitorPageSize {
			break
		}
	}
	if len(items) > limit {
		items = items[:limit]
	}
	if len(items) == 0 {
		return "", errors.New("VPS789 接口未返回任何条目")
	}
	return strings.Join(formatVPS789CFMonitorLines(items), "\n") + "\n", nil
}

func vps789CFMonitorPayload(remarks string, page int) ([]byte, error) {
	criteria := map[string]map[string]string{}
	if remarks != "" {
		criteria["remarks"] = map[string]string{"contains": remarks}
	}
	return json.Marshal(map[string]interface{}{
		"criteria": criteria,
		"page": map[string]interface{}{
			"number": page,
			"size":   vps789CFMonitorPageSize,
			"sort":   []string{"createdTime,asc"},
		},
	})
}
