package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	xraylog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	xprotocol "github.com/xtls/xray-core/common/protocol"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/httpupgrade"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/internet/websocket"
)

const (
	defaultRealDelayURL      = "https://www.gstatic.com/generate_204"
	defaultRealDelayTimeout  = 5000
	defaultRealDelayThreads  = 3
	defaultRealDelayAttempts = 1
	maxRealDelayThreads      = 16
	maxRealDelayAttempts     = 5
	minRealDelayTimeoutMs    = 1000
	maxRealDelayTimeoutMs    = 20000

	defaultFragmentLengthMin   = 100
	defaultFragmentLengthMax   = 200
	defaultFragmentIntervalMin = 10
	defaultFragmentIntervalMax = 20
)

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type vlessRealDelayOptions struct {
	URI       string `json:"vlessURI"`
	TestURL   string `json:"realDelayURL"`
	TimeoutMs int    `json:"realDelayTimeout"`
	Threads   int    `json:"realDelayThreads"`
	Attempts  int    `json:"realDelayAttempts"`
	Limit     int    `json:"realDelayLimit"`
	Filter    bool   `json:"realDelayFilter"`
	Fragment  bool   `json:"realDelayFragment"`
}

func (o *vlessRealDelayOptions) normalize() {
	if o == nil {
		return
	}
	o.URI = strings.TrimSpace(o.URI)
	o.TestURL = strings.TrimSpace(o.TestURL)
	if o.TestURL == "" {
		o.TestURL = defaultRealDelayURL
	}
	if o.TimeoutMs <= 0 {
		o.TimeoutMs = defaultRealDelayTimeout
	}
	if o.TimeoutMs < minRealDelayTimeoutMs {
		o.TimeoutMs = minRealDelayTimeoutMs
	}
	if o.TimeoutMs > maxRealDelayTimeoutMs {
		o.TimeoutMs = maxRealDelayTimeoutMs
	}
	if o.Threads <= 0 {
		o.Threads = defaultRealDelayThreads
	}
	if o.Threads > maxRealDelayThreads {
		o.Threads = maxRealDelayThreads
	}
	if o.Attempts <= 0 {
		o.Attempts = defaultRealDelayAttempts
	}
	if o.Attempts > maxRealDelayAttempts {
		o.Attempts = maxRealDelayAttempts
	}
	if o.Limit < 0 {
		o.Limit = 0
	}
}

type vlessNodeConfig struct {
	UUID          string
	Address       string
	Port          int
	Network       string
	Security      string
	Encryption    string
	Flow          string
	Path          string
	Mode          string
	Host          string
	SNI           string
	Fingerprint   string
	ALPN          []string
	ECH           string
	AllowInsecure bool
	Extra         json.RawMessage
}

type vlessRealDelayResult struct {
	Ms        int
	Text      string
	Success   int
	Attempts  int
	ErrorText string
}

func (c *vlessNodeConfig) summary() string {
	if c == nil {
		return ""
	}
	parts := []string{c.Network, c.Security}
	if c.Network == "xhttp" && c.Mode != "" {
		parts = append(parts, "mode="+c.Mode)
	}
	if c.Encryption != "" && c.Encryption != "none" {
		parts = append(parts, "enc=pq")
	}
	if c.ECH != "" {
		parts = append(parts, "ech=on")
	}
	if c.Fingerprint != "" {
		parts = append(parts, "fp="+c.Fingerprint)
	}
	if sni := firstNonEmpty(c.SNI, c.Host, c.Address); sni != "" {
		parts = append(parts, "sni="+sni)
	}
	return "VLESS(" + strings.Join(parts, ", ") + ")"
}

func validateVLessPQEncryption(enc string) error {
	_, _, _, _, err := parseVLessPQAccount(enc)
	return err
}

func parseVLessNodeURI(raw string) (*vlessNodeConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("节点链接不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("节点链接解析失败: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, fmt.Errorf("仅支持 vless:// 链接")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if !uuidPattern.MatchString(uuid) {
		return nil, errors.New("VLESS UUID 格式无效")
	}
	addr := strings.TrimSpace(u.Hostname())
	if addr == "" {
		return nil, errors.New("VLESS 链接缺少服务器地址")
	}
	port := 443
	if p := strings.TrimSpace(u.Port()); p != "" {
		parsedPort, err := strconv.Atoi(p)
		if err != nil || parsedPort <= 0 || parsedPort > 65535 {
			return nil, fmt.Errorf("VLESS 端口无效: %s", p)
		}
		port = parsedPort
	}

	q := u.Query()
	network := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if network == "" {
		network = "ws"
	}
	switch network {
	case "ws", "websocket":
		network = "ws"
	case "xhttp", "splithttp":
		network = "xhttp"
	case "httpupgrade":
		network = "httpupgrade"
	case "tcp", "raw":
		network = "tcp"
	default:
		return nil, fmt.Errorf("暂不支持的传输协议: %s（支持 ws / xhttp / httpupgrade / tcp）", network)
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	if security != "tls" && security != "none" {
		return nil, fmt.Errorf("暂不支持的安全类型: %s（支持 tls / none）", security)
	}

	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}
	if encryption != "none" {
		if err := validateVLessPQEncryption(encryption); err != nil {
			return nil, err
		}
	}

	flow := strings.TrimSpace(q.Get("flow"))
	switch flow {
	case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
	default:
		return nil, fmt.Errorf("暂不支持的 flow: %s", flow)
	}
	if flow != "" && encryption == "none" && network != "tcp" {
		// Vision requires either raw TCP+TLS or VLESS encryption (CommonConn).
		flow = ""
	}

	path := q.Get("path")
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if network == "xhttp" {
		if mode == "" {
			mode = "auto"
		}
		switch mode {
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			return nil, fmt.Errorf("不支持的 xhttp mode: %s", mode)
		}
	}

	var alpn []string
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		for _, item := range strings.Split(rawALPN, ",") {
			item = strings.TrimSpace(item)
			if item != "" {
				alpn = append(alpn, item)
			}
		}
	}

	allowInsecure := isTruthyParam(q.Get("allowInsecure")) || isTruthyParam(q.Get("insecure"))

	var extra json.RawMessage
	if rawExtra := strings.TrimSpace(q.Get("extra")); rawExtra != "" {
		var tmp map[string]interface{}
		if err := json.Unmarshal([]byte(rawExtra), &tmp); err != nil {
			return nil, fmt.Errorf("xhttp extra JSON 无效: %w", err)
		}
		extra = json.RawMessage(rawExtra)
	}

	ech := strings.TrimSpace(extractRawQueryParamPreservePlus(u.RawQuery, "ech"))
	if ech == "" {
		ech = strings.TrimSpace(q.Get("ech"))
	}

	return &vlessNodeConfig{
		UUID:          uuid,
		Address:       addr,
		Port:          port,
		Network:       network,
		Security:      security,
		Encryption:    encryption,
		Flow:          flow,
		Path:          path,
		Mode:          mode,
		Host:          strings.TrimSpace(q.Get("host")),
		SNI:           strings.TrimSpace(q.Get("sni")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		ALPN:          alpn,
		ECH:           ech,
		AllowInsecure: allowInsecure,
		Extra:         extra,
	}, nil
}

func extractRawQueryParamPreservePlus(rawQuery, key string) string {
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		decodedKey, err := url.QueryUnescape(k)
		if err != nil || decodedKey != key {
			continue
		}
		protected := strings.ReplaceAll(v, "+", "%2B")
		decodedVal, err := url.QueryUnescape(protected)
		if err != nil {
			return v
		}
		return decodedVal
	}
	return ""
}

func isTruthyParam(v string) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func parseVLessPQAccount(enc string) (xorMode uint32, seconds uint32, padding string, key string, err error) {
	parts := strings.Split(enc, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return 0, 0, "", "", fmt.Errorf("不支持的 VLESS encryption 参数")
	}
	switch parts[1] {
	case "native":
		xorMode = 0
	case "xorpub":
		xorMode = 1
	case "random":
		xorMode = 2
	default:
		return 0, 0, "", "", fmt.Errorf("不支持的 VLESS encryption 模式: %s", parts[1])
	}
	switch parts[2] {
	case "1rtt":
		seconds = 0
	case "0rtt":
		seconds = 1
	default:
		return 0, 0, "", "", fmt.Errorf("不支持的 VLESS encryption RTT 模式: %s", parts[2])
	}
	var paddingParts []string
	var keyParts []string
	hasKey := false
	for _, seg := range parts[3:] {
		if len(seg) < 20 {
			if hasKey {
				return 0, 0, "", "", fmt.Errorf("VLESS encryption 密钥段后不应再出现短填充段")
			}
			paddingParts = append(paddingParts, seg)
			continue
		}
		raw, decErr := base64.RawURLEncoding.DecodeString(seg)
		if decErr != nil || (len(raw) != 32 && len(raw) != 1184) {
			return 0, 0, "", "", fmt.Errorf("VLESS encryption 密钥段无效")
		}
		hasKey = true
		keyParts = append(keyParts, seg)
	}
	if !hasKey {
		return 0, 0, "", "", fmt.Errorf("VLESS encryption 缺少有效密钥段")
	}
	return xorMode, seconds, strings.Join(paddingParts, "."), strings.Join(keyParts, "."), nil
}

func splitEarlyDataPath(rawPath string) (string, uint32) {
	path := firstNonEmpty(rawPath, "/")
	var ed uint32
	if u, err := url.Parse(path); err == nil {
		if q := u.Query(); q.Get("ed") != "" {
			if parsed, convErr := strconv.Atoi(q.Get("ed")); convErr == nil && parsed > 0 {
				ed = uint32(parsed)
			}
			q.Del("ed")
			u.RawQuery = q.Encode()
			path = u.String()
		}
	}
	return path, ed
}

func parseXHTTPRange(raw json.RawMessage) (*splithttp.RangeConfig, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return &splithttp.RangeConfig{}, nil
	}
	var n int32
	if err := json.Unmarshal(raw, &n); err == nil {
		return &splithttp.RangeConfig{From: n, To: n}, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return &splithttp.RangeConfig{}, nil
		}
		left, right, hasDash := strings.Cut(s, "-")
		from, err1 := strconv.Atoi(strings.TrimSpace(left))
		if err1 != nil {
			return nil, fmt.Errorf("xhttp range 无效: %s", s)
		}
		to := from
		if hasDash {
			parsedTo, err2 := strconv.Atoi(strings.TrimSpace(right))
			if err2 != nil {
				return nil, fmt.Errorf("xhttp range 无效: %s", s)
			}
			to = parsedTo
		}
		return &splithttp.RangeConfig{From: int32(from), To: int32(to)}, nil
	}
	var obj struct {
		From int32 `json:"from"`
		To   int32 `json:"to"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return &splithttp.RangeConfig{From: obj.From, To: obj.To}, nil
	}
	return nil, fmt.Errorf("xhttp range 格式无效: %s", trimmed)
}

func buildSplitHTTPConfig(rawPath, hostHeader, mode string, extra json.RawMessage) (*splithttp.Config, error) {
	cfg := &splithttp.Config{
		Host: hostHeader,
		Path: firstNonEmpty(rawPath, "/"),
		Mode: firstNonEmpty(mode, "auto"),
	}
	hasCustomXmux := false
	if len(extra) > 0 {
		var ext struct {
			Headers              map[string]string `json:"headers"`
			XPaddingBytes        json.RawMessage   `json:"xPaddingBytes"`
			XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
			XPaddingKey          string            `json:"xPaddingKey"`
			XPaddingHeader       string            `json:"xPaddingHeader"`
			XPaddingPlacement    string            `json:"xPaddingPlacement"`
			XPaddingMethod       string            `json:"xPaddingMethod"`
			UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
			SessionPlacement     string            `json:"sessionPlacement"`
			SessionKey           string            `json:"sessionKey"`
			SeqPlacement         string            `json:"seqPlacement"`
			SeqKey               string            `json:"seqKey"`
			UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
			UplinkDataKey        string            `json:"uplinkDataKey"`
			UplinkChunkSize      json.RawMessage   `json:"uplinkChunkSize"`
			NoGRPCHeader         bool              `json:"noGRPCHeader"`
			NoSSEHeader          bool              `json:"noSSEHeader"`
			ScMaxEachPostBytes   json.RawMessage   `json:"scMaxEachPostBytes"`
			ScMinPostsIntervalMs json.RawMessage   `json:"scMinPostsIntervalMs"`
			ScMaxBufferedPosts   int64             `json:"scMaxBufferedPosts"`
			ScStreamUpServerSecs json.RawMessage   `json:"scStreamUpServerSecs"`
			ServerMaxHeaderBytes int32             `json:"serverMaxHeaderBytes"`
			Xmux                 *struct {
				MaxConcurrency   json.RawMessage `json:"maxConcurrency"`
				MaxConnections   json.RawMessage `json:"maxConnections"`
				CMaxReuseTimes   json.RawMessage `json:"cMaxReuseTimes"`
				HMaxRequestTimes json.RawMessage `json:"hMaxRequestTimes"`
				HMaxReusableSecs json.RawMessage `json:"hMaxReusableSecs"`
				HKeepAlivePeriod int64           `json:"hKeepAlivePeriod"`
			} `json:"xmux"`
		}
		if err := json.Unmarshal(extra, &ext); err != nil {
			return nil, fmt.Errorf("xhttp extra JSON 无效: %w", err)
		}
		if len(ext.Headers) > 0 {
			headers := make(map[string]string, len(ext.Headers))
			for k, v := range ext.Headers {
				if strings.EqualFold(k, "host") {
					if cfg.Host == "" {
						cfg.Host = v
					}
					continue
				}
				headers[k] = v
			}
			cfg.Headers = headers
		}
		var err error
		if cfg.XPaddingBytes, err = parseXHTTPRange(ext.XPaddingBytes); err != nil {
			return nil, err
		}
		if cfg.UplinkChunkSize, err = parseXHTTPRange(ext.UplinkChunkSize); err != nil {
			return nil, err
		}
		if cfg.ScMaxEachPostBytes, err = parseXHTTPRange(ext.ScMaxEachPostBytes); err != nil {
			return nil, err
		}
		if cfg.ScMinPostsIntervalMs, err = parseXHTTPRange(ext.ScMinPostsIntervalMs); err != nil {
			return nil, err
		}
		if cfg.ScStreamUpServerSecs, err = parseXHTTPRange(ext.ScStreamUpServerSecs); err != nil {
			return nil, err
		}
		cfg.XPaddingObfsMode = ext.XPaddingObfsMode
		cfg.XPaddingKey = ext.XPaddingKey
		cfg.XPaddingHeader = ext.XPaddingHeader
		cfg.XPaddingPlacement = ext.XPaddingPlacement
		cfg.XPaddingMethod = ext.XPaddingMethod
		cfg.UplinkHTTPMethod = ext.UplinkHTTPMethod
		cfg.SessionPlacement = ext.SessionPlacement
		cfg.SessionKey = ext.SessionKey
		cfg.SeqPlacement = ext.SeqPlacement
		cfg.SeqKey = ext.SeqKey
		cfg.UplinkDataPlacement = ext.UplinkDataPlacement
		cfg.UplinkDataKey = ext.UplinkDataKey
		cfg.NoGRPCHeader = ext.NoGRPCHeader
		cfg.NoSSEHeader = ext.NoSSEHeader
		cfg.ScMaxBufferedPosts = ext.ScMaxBufferedPosts
		cfg.ServerMaxHeaderBytes = ext.ServerMaxHeaderBytes
		if ext.Xmux != nil {
			hasCustomXmux = true
			xmux := &splithttp.XmuxConfig{HKeepAlivePeriod: ext.Xmux.HKeepAlivePeriod}
			if xmux.MaxConcurrency, err = parseXHTTPRange(ext.Xmux.MaxConcurrency); err != nil {
				return nil, err
			}
			if xmux.MaxConnections, err = parseXHTTPRange(ext.Xmux.MaxConnections); err != nil {
				return nil, err
			}
			if xmux.CMaxReuseTimes, err = parseXHTTPRange(ext.Xmux.CMaxReuseTimes); err != nil {
				return nil, err
			}
			if xmux.HMaxRequestTimes, err = parseXHTTPRange(ext.Xmux.HMaxRequestTimes); err != nil {
				return nil, err
			}
			if xmux.HMaxReusableSecs, err = parseXHTTPRange(ext.Xmux.HMaxReusableSecs); err != nil {
				return nil, err
			}
			if xmux.MaxConnections.GetTo() > 0 && xmux.MaxConcurrency.GetTo() > 0 {
				return nil, errors.New("xhttp xmux maxConnections 与 maxConcurrency 不能同时设置")
			}
			cfg.Xmux = xmux
		}
	}

	if cfg.XPaddingBytes == nil {
		cfg.XPaddingBytes = &splithttp.RangeConfig{}
	}
	if cfg.XPaddingBytes.From != 0 || cfg.XPaddingBytes.To != 0 {
		if cfg.XPaddingBytes.From <= 0 || cfg.XPaddingBytes.To <= 0 {
			return nil, errors.New("xPaddingBytes 不能为 0 或负数")
		}
	}
	if cfg.XPaddingKey == "" {
		cfg.XPaddingKey = "x_padding"
	}
	if cfg.XPaddingHeader == "" {
		cfg.XPaddingHeader = "X-Padding"
	}
	switch cfg.XPaddingPlacement {
	case "":
		cfg.XPaddingPlacement = "queryInHeader"
	case "cookie", "header", "query", "queryInHeader":
	default:
		return nil, fmt.Errorf("不支持的 xPaddingPlacement: %s", cfg.XPaddingPlacement)
	}
	switch cfg.XPaddingMethod {
	case "":
		cfg.XPaddingMethod = "repeat-x"
	case "repeat-x", "tokenish":
	default:
		return nil, fmt.Errorf("不支持的 xPaddingMethod: %s", cfg.XPaddingMethod)
	}
	if cfg.UplinkHTTPMethod == "" {
		cfg.UplinkHTTPMethod = "POST"
	}
	cfg.UplinkHTTPMethod = strings.ToUpper(cfg.UplinkHTTPMethod)
	if cfg.UplinkHTTPMethod == "GET" && cfg.Mode != "packet-up" {
		return nil, errors.New("uplinkHTTPMethod 为 GET 时仅支持 packet-up 模式")
	}
	switch cfg.SessionPlacement {
	case "":
		cfg.SessionPlacement = "path"
	case "path", "cookie", "header", "query":
	default:
		return nil, fmt.Errorf("不支持的 sessionPlacement: %s", cfg.SessionPlacement)
	}
	switch cfg.SeqPlacement {
	case "":
		cfg.SeqPlacement = "path"
	case "path", "cookie", "header", "query":
	default:
		return nil, fmt.Errorf("不支持的 seqPlacement: %s", cfg.SeqPlacement)
	}
	if cfg.SessionPlacement != "path" && cfg.SessionKey == "" {
		switch cfg.SessionPlacement {
		case "cookie", "query":
			cfg.SessionKey = "x_session"
		case "header":
			cfg.SessionKey = "X-Session"
		}
	}
	if cfg.SeqPlacement != "path" && cfg.SeqKey == "" {
		switch cfg.SeqPlacement {
		case "cookie", "query":
			cfg.SeqKey = "x_seq"
		case "header":
			cfg.SeqKey = "X-Seq"
		}
	}
	switch cfg.UplinkDataPlacement {
	case "":
		cfg.UplinkDataPlacement = splithttp.PlacementAuto
	case splithttp.PlacementAuto, splithttp.PlacementBody:
	case splithttp.PlacementCookie, splithttp.PlacementHeader:
		if cfg.Mode != "packet-up" {
			return nil, fmt.Errorf("uplinkDataPlacement 为 %s 时仅支持 packet-up 模式", cfg.UplinkDataPlacement)
		}
	default:
		return nil, fmt.Errorf("不支持的 uplinkDataPlacement: %s", cfg.UplinkDataPlacement)
	}
	if cfg.UplinkDataPlacement != splithttp.PlacementBody && cfg.UplinkDataKey == "" {
		switch cfg.UplinkDataPlacement {
		case splithttp.PlacementCookie:
			cfg.UplinkDataKey = "x_data"
		case splithttp.PlacementAuto, splithttp.PlacementHeader:
			cfg.UplinkDataKey = "X-Data"
		}
	}
	if cfg.ServerMaxHeaderBytes < 0 {
		return nil, errors.New("serverMaxHeaderBytes 不能为负数")
	}
	if !hasCustomXmux {
		cfg.Xmux = &splithttp.XmuxConfig{
			MaxConcurrency:   &splithttp.RangeConfig{From: 1, To: 1},
			HMaxRequestTimes: &splithttp.RangeConfig{From: 600, To: 900},
			HMaxReusableSecs: &splithttp.RangeConfig{From: 1800, To: 3000},
		}
	}
	return cfg, nil
}

func buildVLessXrayCoreConfig(node *vlessNodeConfig, targetAddr string, targetPort int, enableFragment bool) (*core.Config, error) {
	if node == nil {
		return nil, errors.New("节点配置为空")
	}
	targetAddr = strings.TrimSpace(targetAddr)
	if targetAddr == "" {
		targetAddr = node.Address
	}
	if targetPort <= 0 {
		targetPort = node.Port
	}
	if targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("目标端口无效: %d", targetPort)
	}

	account := &vless.Account{
		Id:   node.UUID,
		Flow: node.Flow,
	}
	enc := firstNonEmpty(node.Encryption, "none")
	if enc == "none" {
		account.Encryption = "none"
	} else {
		xorMode, seconds, padding, key, err := parseVLessPQAccount(enc)
		if err != nil {
			return nil, err
		}
		account.XorMode = xorMode
		account.Seconds = seconds
		account.Padding = padding
		account.Encryption = key
	}

	sni := firstNonEmpty(node.SNI, node.Host, node.Address)
	hostHeader := firstNonEmpty(node.Host, node.SNI, node.Address)

	stream := &internet.StreamConfig{
		ProtocolName: node.Network,
	}
	switch node.Network {
	case "ws":
		wsPath, ed := splitEarlyDataPath(node.Path)
		stream.ProtocolName = "websocket"
		stream.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "websocket",
				Settings: xserial.ToTypedMessage(&websocket.Config{
					Host: hostHeader,
					Path: wsPath,
					Ed:   ed,
				}),
			},
		}
	case "xhttp":
		xhttpCfg, err := buildSplitHTTPConfig(node.Path, hostHeader, node.Mode, node.Extra)
		if err != nil {
			return nil, err
		}
		stream.ProtocolName = "splithttp"
		stream.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "splithttp",
				Settings:     xserial.ToTypedMessage(xhttpCfg),
			},
		}
	case "httpupgrade":
		huPath, ed := splitEarlyDataPath(node.Path)
		stream.ProtocolName = "httpupgrade"
		stream.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "httpupgrade",
				Settings: xserial.ToTypedMessage(&httpupgrade.Config{
					Host: hostHeader,
					Path: huPath,
					Ed:   ed,
				}),
			},
		}
	case "tcp":
		stream.ProtocolName = "tcp"
	default:
		return nil, fmt.Errorf("暂不支持的传输协议: %s", node.Network)
	}

	if node.Security == "tls" {
		fp := strings.ToLower(strings.TrimSpace(node.Fingerprint))
		if fp != "" && fp != "unsafe" && xraytls.GetFingerprint(fp) == nil {
			return nil, fmt.Errorf("未知的 TLS 指纹: %s", node.Fingerprint)
		}
		tlsCfg := &xraytls.Config{
			ServerName:    sni,
			AllowInsecure: node.AllowInsecure,
			Fingerprint:   fp,
			NextProtocol:  node.ALPN,
			EchConfigList: node.ECH,
		}
		stream.SecurityType = xserial.GetMessageType(tlsCfg)
		stream.SecuritySettings = []*xserial.TypedMessage{xserial.ToTypedMessage(tlsCfg)}
	}

	useFragment := enableFragment && node.Security == "tls"
	if useFragment {
		stream.SocketSettings = &internet.SocketConfig{
			DialerProxy: "fragment",
		}
	}

	outbounds := []*core.OutboundHandlerConfig{
		{
			Tag: "proxy",
			SenderSettings: xserial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: stream,
			}),
			ProxySettings: xserial.ToTypedMessage(&vlessoutbound.Config{
				Vnext: &xprotocol.ServerEndpoint{
					Address: xnet.NewIPOrDomain(xnet.ParseAddress(targetAddr)),
					Port:    uint32(targetPort),
					User: &xprotocol.User{
						Account: xserial.ToTypedMessage(account),
					},
				},
			}),
		},
	}

	if useFragment {
		outbounds = append(outbounds, &core.OutboundHandlerConfig{
			Tag: "fragment",
			ProxySettings: xserial.ToTypedMessage(&freedom.Config{
				Fragment: &freedom.Fragment{
					PacketsFrom: 0,
					PacketsTo:   1,
					LengthMin:   defaultFragmentLengthMin,
					LengthMax:   defaultFragmentLengthMax,
					IntervalMin: defaultFragmentIntervalMin,
					IntervalMax: defaultFragmentIntervalMax,
				},
			}),
		})
	}

	return &core.Config{
		App: []*xserial.TypedMessage{
			xserial.ToTypedMessage(&xraylog.Config{
				ErrorLogType:  xraylog.LogType_None,
				AccessLogType: xraylog.LogType_None,
				ErrorLogLevel: clog.Severity_Unknown,
			}),
			xserial.ToTypedMessage(&dispatcher.Config{}),
			xserial.ToTypedMessage(&proxyman.InboundConfig{}),
			xserial.ToTypedMessage(&proxyman.OutboundConfig{}),
			xserial.ToTypedMessage(&policy.Config{
				Level: map[uint32]*policy.Policy{
					0: {
						Timeout: &policy.Policy_Timeout{
							Handshake:      &policy.Second{Value: 8},
							ConnectionIdle: &policy.Second{Value: 12},
							UplinkOnly:     &policy.Second{Value: 1},
							DownlinkOnly:   &policy.Second{Value: 1},
						},
					},
				},
			}),
		},
		Outbound: outbounds,
	}, nil
}

func validateRealDelayURL(raw string) (*url.URL, int, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, 0, fmt.Errorf("真连接测试地址无效: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, 0, errors.New("真连接测试地址必须是有效的 http/https URL")
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed <= 0 || parsed > 65535 {
			return nil, 0, fmt.Errorf("真连接测试端口无效: %s", p)
		}
		port = parsed
	}
	return u, port, nil
}

func checkDoHReachable(ctx context.Context, dnsServer string) error {
	parsed, err := url.Parse(dnsServer)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("DoH 地址无效")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	conn, err := dialContextWithTimeout(checkCtx, "tcp", net.JoinHostPort(parsed.Hostname(), port), 4*time.Second)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

func warmupVLessECH(ctx context.Context, node *vlessNodeConfig, onLog func(string)) {
	if node == nil || node.Security != "tls" || !strings.Contains(node.ECH, "://") {
		return
	}
	ensureSystemCAEnv()
	nameToQuery := firstNonEmpty(node.SNI, node.Host, node.Address)
	dnsServer := node.ECH
	if parts := strings.Split(node.ECH, "+"); len(parts) == 2 {
		nameToQuery = strings.TrimSpace(parts[0])
		dnsServer = strings.TrimSpace(parts[1])
	}
	if nameToQuery == "" || dnsServer == "" {
		return
	}
	if strings.HasPrefix(dnsServer, "https://") || strings.HasPrefix(dnsServer, "http://") {
		if err := checkDoHReachable(ctx, dnsServer); err != nil {
			if onLog != nil {
				onLog("ECH DoH 服务器暂不可达（跳过预热以免阻塞 30s）: " + classifyRealDelayError(err))
			}
			return
		}
	}
	done := make(chan error, 1)
	go func() {
		_, err := xraytls.QueryRecord(nameToQuery, dnsServer, "full", nil)
		done <- err
	}()
	select {
	case err := <-done:
		if onLog != nil {
			if err != nil {
				onLog("ECH 配置预热失败（后续握手将继续重试）: " + classifyRealDelayError(err))
			} else {
				onLog("ECH 配置预热成功（已缓存）: " + nameToQuery)
			}
		}
	case <-time.After(5 * time.Second):
		if onLog != nil {
			onLog("ECH 配置预热超时（5s），将在测速过程中继续获取")
		}
	case <-ctx.Done():
	}
}

func classifyRealDelayError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "ech"):
		return "ECH失败"
	case strings.Contains(msg, "deadline exceeded"), strings.Contains(msg, "timeout"), strings.Contains(msg, "canceled"):
		return "超时"
	case strings.Contains(msg, "bad handshake"), strings.Contains(msg, "websocket"):
		return "WS握手失败"
	case strings.Contains(msg, "tls"), strings.Contains(msg, "x509"), strings.Contains(msg, "certificate"):
		return "TLS失败"
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "refused"):
		return "连接被拒"
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "reset by peer"):
		return "连接重置"
	case strings.Contains(msg, "eof"):
		return "对端断开"
	default:
		return sanitizeErrorText(err.Error(), 60)
	}
}

func probeVLessRealDelayOnce(ctx context.Context, node *vlessNodeConfig, targetAddr string, targetPort int, parsedTestURL *url.URL, destPort int, probeTimeout time.Duration, enableFragment bool) (ms int, errText string) {
	defer func() {
		if r := recover(); r != nil {
			ms = -1
			errText = fmt.Sprintf("内核异常: %v", r)
		}
	}()

	ensureSystemCAEnv()
	coreCfg, err := buildVLessXrayCoreConfig(node, targetAddr, targetPort, enableFragment)
	if err != nil {
		return -1, sanitizeErrorText(err.Error(), 60)
	}
	instance, err := core.New(coreCfg)
	if err != nil {
		return -1, classifyRealDelayError(err)
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		return -1, classifyRealDelayError(err)
	}
	defer instance.Close()

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	dest := xnet.TCPDestination(xnet.ParseAddress(parsedTestURL.Hostname()), xnet.Port(destPort))
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			return core.Dial(dCtx, instance, dest)
		},
		TLSClientConfig: tlsConfigWithRootCAs(parsedTestURL.Hostname()),
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   probeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, parsedTestURL.String(), nil)
	if err != nil {
		return -1, sanitizeErrorText(err.Error(), 60)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return -1, classifyRealDelayError(err)
	}
	elapsed := int(time.Since(start).Milliseconds())
	if elapsed < 1 {
		elapsed = 1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return elapsed, ""
	}
	return -1, fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func probeVLessRealDelay(ctx context.Context, node *vlessNodeConfig, targetAddr string, targetPort int, parsedTestURL *url.URL, destPort int, probeTimeout time.Duration, attempts int, enableFragment bool) vlessRealDelayResult {
	if attempts <= 0 {
		attempts = 1
	}
	var totalMs int
	success := 0
	lastErr := ""
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			lastErr = "任务已终止"
			break
		}
		ms, errText := probeVLessRealDelayOnce(ctx, node, targetAddr, targetPort, parsedTestURL, destPort, probeTimeout, enableFragment)
		if ms > 0 {
			success++
			totalMs += ms
		} else {
			lastErr = errText
		}
	}
	if success == 0 {
		return vlessRealDelayResult{
			Ms:        -1,
			Text:      "-1",
			Success:   0,
			Attempts:  attempts,
			ErrorText: lastErr,
		}
	}
	avgMs := totalMs / success
	text := fmt.Sprintf("%dms", avgMs)
	if attempts > 1 {
		text = fmt.Sprintf("%dms (%d/%d)", avgMs, success, attempts)
	}
	return vlessRealDelayResult{
		Ms:       avgMs,
		Text:     text,
		Success:  success,
		Attempts: attempts,
	}
}

func formatRealDelaySortKey(ms int) int {
	if ms > 0 {
		return ms
	}
	return 1<<30 - 1
}

func sortNSBByRealDelay(results []iptestResult) {
	sort.Slice(results, func(i, j int) bool {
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
		if results[i].lossRate != results[j].lossRate {
			return results[i].lossRate < results[j].lossRate
		}
		return results[i].tcpDuration < results[j].tcpDuration
	})
}

func officialRealDelayBucket(res TestResult) int {
	if res.RealDelayMs > 0 {
		return 0
	}
	if res.RealDelayMs == 0 && strings.TrimSpace(res.RealDelay) == "" {
		return 1
	}
	return 2
}

func sortOfficialByRealDelay(results []TestResult) {
	sort.Slice(results, func(i, j int) bool {
		bi, bj := officialRealDelayBucket(results[i]), officialRealDelayBucket(results[j])
		if bi != bj {
			return bi < bj
		}
		if bi == 0 && results[i].RealDelayMs != results[j].RealDelayMs {
			return results[i].RealDelayMs < results[j].RealDelayMs
		}
		if results[i].LossRate != results[j].LossRate {
			return results[i].LossRate < results[j].LossRate
		}
		return results[i].AvgLatency < results[j].AvgLatency
	})
}

func runNSBRealDelayBatch(ctx context.Context, session *appSession, results []iptestResult, opts vlessRealDelayOptions, compact bool) ([]iptestResult, bool) {
	opts.normalize()
	node, err := parseVLessNodeURI(opts.URI)
	if err != nil {
		session.sendWSMessage("error", "真连接节点解析失败: "+err.Error())
		return results, false
	}
	parsedURL, destPort, err := validateRealDelayURL(opts.TestURL)
	if err != nil {
		session.sendWSMessage("error", err.Error())
		return results, false
	}
	total := len(results)
	if total == 0 {
		return results, false
	}
	runCount := total
	if opts.Limit > 0 && opts.Limit < runCount {
		runCount = opts.Limit
	}

	fragLabel := ""
	if opts.Fragment && node.Security == "tls" {
		fragLabel = "，TLS分片=开"
	}
	session.sendWSMessage("log", fmt.Sprintf("开始真连接延迟测试：%s，待测 %d/%d，并发=%d，超时=%dms，次数=%d%s，目标=%s",
		node.summary(), runCount, total, opts.Threads, opts.TimeoutMs, opts.Attempts, fragLabel, parsedURL.String()))
	warmupVLessECH(ctx, node, func(msg string) {
		session.sendWSMessage("log", msg)
	})
	reportNSBProgress(session, "realdelay", 0, runCount, "真连接测试中")

	probeTimeout := time.Duration(opts.TimeoutMs) * time.Millisecond
	var mu sync.Mutex
	okCount := 0
	failCount := 0
	reasonCounts := map[string]int{}

	wasCanceled := runBoundedWorkers(ctx, runCount, opts.Threads, runCount, func(current, total int) {
		reportNSBProgress(session, "realdelay", min(current, total), total, "真连接测试中")
	}, func(idx int) {
		if ctx.Err() != nil {
			return
		}
		res := &results[idx]
		r := probeVLessRealDelay(ctx, node, res.ipAddr, res.port, parsedURL, destPort, probeTimeout, opts.Attempts, opts.Fragment)
		mu.Lock()
		res.realDelayMs = r.Ms
		res.realDelay = r.Text
		res.realDelayErr = r.ErrorText
		res.realDelayTested = true
		res.realDelaySuccess = r.Success
		res.realDelayAttempts = r.Attempts
		if r.Ms > 0 {
			okCount++
		} else {
			failCount++
			if r.ErrorText != "" {
				reasonCounts[r.ErrorText]++
			}
		}
		snapshot := res.toNSBLiveMessage(res.speedText, compact)
		mu.Unlock()
		session.sendWSMessage("nsb_scan_result", snapshot)
	})

	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", fmt.Sprintf("真连接测试已终止：可用 %d / 失败 %d", okCount, failCount))
	} else {
		session.sendWSMessage("log", fmt.Sprintf("真连接测试完成：可用 %d / 失败 %d", okCount, failCount))
	}
	if failCount > 0 && len(reasonCounts) > 0 {
		session.sendWSMessage("log", formatFailureSummary("真连接失败统计", reasonCounts, map[string]string{}))
	}

	sortNSBByRealDelay(results)
	if opts.Filter && !wasCanceled && ctx.Err() == nil {
		kept := make([]iptestResult, 0, len(results))
		removedFailed := 0
		untestedKept := 0
		for _, res := range results {
			if res.realDelayTested && res.realDelayMs <= 0 {
				removedFailed++
				continue
			}
			if !res.realDelayTested {
				untestedKept++
			}
			kept = append(kept, res)
		}
		if removedFailed > 0 || untestedKept > 0 {
			if untestedKept > 0 {
				session.sendWSMessage("log", fmt.Sprintf("已剔除真连接 -1 不可用项 %d 条，保留可用/未测 %d 条（含未测 %d 条）", removedFailed, len(kept), untestedKept))
			} else {
				session.sendWSMessage("log", fmt.Sprintf("已剔除真连接 -1 不可用项 %d 条，保留 %d 条", removedFailed, len(kept)))
			}
		}
		results = kept
	}
	return results, wasCanceled
}

func runOfficialRealDelayBatch(ctx context.Context, session *appSession, results []TestResult, opts vlessRealDelayOptions) ([]TestResult, bool) {
	opts.normalize()
	node, err := parseVLessNodeURI(opts.URI)
	if err != nil {
		session.sendWSMessage("error", "真连接节点解析失败: "+err.Error())
		return results, false
	}
	parsedURL, destPort, err := validateRealDelayURL(opts.TestURL)
	if err != nil {
		session.sendWSMessage("error", err.Error())
		return results, false
	}
	total := len(results)
	if total == 0 {
		return results, false
	}
	runCount := total
	if opts.Limit > 0 && opts.Limit < runCount {
		runCount = opts.Limit
	}

	fragLabel := ""
	if opts.Fragment && node.Security == "tls" {
		fragLabel = "，TLS分片=开"
	}
	session.sendWSMessage("log", fmt.Sprintf("开始官方真连接延迟测试：%s，待测 %d/%d，并发=%d，超时=%dms，次数=%d%s，目标=%s",
		node.summary(), runCount, total, opts.Threads, opts.TimeoutMs, opts.Attempts, fragLabel, parsedURL.String()))
	warmupVLessECH(ctx, node, func(msg string) {
		session.sendWSMessage("log", msg)
	})
	session.sendWSMessage("official_realdelay_progress", map[string]int{"current": 0, "total": runCount})

	probeTimeout := time.Duration(opts.TimeoutMs) * time.Millisecond
	var mu sync.Mutex
	okCount := 0
	failCount := 0

	wasCanceled := runBoundedWorkers(ctx, runCount, opts.Threads, runCount, func(current, total int) {
		session.sendWSMessage("official_realdelay_progress", map[string]int{"current": min(current, total), "total": total})
	}, func(idx int) {
		if ctx.Err() != nil {
			return
		}
		res := &results[idx]
		r := probeVLessRealDelay(ctx, node, res.IP, res.Port, parsedURL, destPort, probeTimeout, opts.Attempts, opts.Fragment)
		mu.Lock()
		res.RealDelayMs = r.Ms
		res.RealDelay = r.Text
		res.RealDelayErr = r.ErrorText
		if r.Ms > 0 {
			okCount++
		} else {
			failCount++
		}
		snapshot := *res
		mu.Unlock()
		session.sendWSMessage("official_realdelay_result", snapshot)
	})

	sortOfficialByRealDelay(results)
	if opts.Filter && !wasCanceled && ctx.Err() == nil {
		kept := make([]TestResult, 0, len(results))
		removedFailed := 0
		untestedKept := 0
		for _, res := range results {
			if officialRealDelayBucket(res) == 2 {
				removedFailed++
				continue
			}
			if officialRealDelayBucket(res) == 1 {
				untestedKept++
			}
			kept = append(kept, res)
		}
		if removedFailed > 0 || untestedKept > 0 {
			if untestedKept > 0 {
				session.sendWSMessage("log", fmt.Sprintf("官方已剔除真连接 -1 不可用项 %d 条，保留可用/未测 %d 条（含未测 %d 条）", removedFailed, len(kept), untestedKept))
			} else {
				session.sendWSMessage("log", fmt.Sprintf("官方已剔除真连接 -1 不可用项 %d 条，保留 %d 条", removedFailed, len(kept)))
			}
		}
		results = kept
	}

	session.testMutex.Lock()
	session.testResults = append([]TestResult(nil), results...)
	session.testMutex.Unlock()

	if wasCanceled || ctx.Err() != nil {
		session.sendWSMessage("log", fmt.Sprintf("官方真连接测试已终止：可用 %d / 失败 %d", okCount, failCount))
	} else {
		session.sendWSMessage("log", fmt.Sprintf("官方真连接测试完成：可用 %d / 失败 %d", okCount, failCount))
	}
	session.sendWSMessage("official_realdelay_complete", results)
	return results, wasCanceled
}
