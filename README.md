# CFData-Web

CFData-Web 是一个基于 Go 的 Cloudflare IP 测试与筛选工具，提供本地 Web 与 CLI 两种使用方式，支持官方 IP 段扫描、非标目标测试、测速、结果筛选、导出和 GitHub 上传。

[在线演示站](https://cfdata-demo.cce.de5.net/) 仅使用浏览器内虚拟数据，用于预览界面与交互；真实使用请下载正式版本。

![image](img/demo.png)

### 更新说明

项目基于原版 `PoemMisty/CFData-WEB` 维护，新增 edgetunnel/BestCF/VPS789 在线优选源与镜像回退、优选域名直测（`/cdn-cgi/trace`，实时按延迟排序）、测速流程优化与 Android APK 正式签名构建支持。

## 功能

- 官方优选：扫描 Cloudflare IPv4/IPv6，按数据中心继续详细延迟测试。
- 非标优选：上传本地 txt/csv、选择内置渠道或填写网络 URL，支持 GitHub Raw 自动镜像回退；域名直测 `/cdn-cgi/trace` 并实时排序，IP/CIDR 自动采样。
- 测速：支持单点测速、批量测速、非标并发测速和测速阈值筛选。
- 链路复验：扫描完成后对候选做真实 TCP+TLS+HTTP 探针验证，自动剔除不可用项；Web 支持手动复验按钮。
- 导出：支持 CSV/TXT、自定义字段、IP 类型筛选、合格结果筛选。
- 上传：支持将导出结果上传到 GitHub。
- CLI：交互菜单、参数设置向导、定时任务、配置自动迁移。
- APK：支持 Android WebView 壳运行内置后端。

## 快速开始

从 [Releases](https://github.com/zhu748/CFData-WEB/releases/latest) 下载对应平台程序后运行。

默认启动 Web 模式：

```text
服务启动于 http://localhost:13335
当前测速网址: auto
```

浏览器打开终端中的地址即可使用。

CLI 模式（进入交互菜单）：

```bash
./cfdata-linux-amd64 -cli
```

菜单提供：按配置启动（菜单 1，等价 `-cli qs`）、自定义参数启动（向导）、修改配置参数、定时任务、帮助。

首次使用 CLI 配置文件时会生成模板并退出，编辑配置后重新运行即可；也可通过菜单「修改配置参数」逐项设置。升级后启动时若配置键名有变化会提示迁移：同名值保留，原文件备份为 `.bak`，非交互环境自动跳过。

简单示例：

```bash
# 交互菜单（不带其他参数时默认进入菜单）
./cfdata-linux-amd64 -cli

# 按已保存配置快速启动（qs 大小写不敏感）
./cfdata-linux-amd64 -cli qs

# 官方模式直接执行：扫描 IPv4，测试 443 端口，测速地址自动选择
./cfdata-linux-amd64 -cli -mode official -offiptype 4 -offport 443 -offurl auto

# 非标模式直接执行：读取本地文件，开启 TLS 和 5 个测速线程
./cfdata-linux-amd64 -cli -mode nsb -nsbfile ip.txt -nsbtls=true -nsbspeedtest 5 -nsburl auto
```

## Web 使用

界面顶部「扫描方式」选择器支持 TCPing（默认）和 HTTPing。不同扫描模式的延迟数据不可互相比较，仅同模式内的对比才有意义。

### 扫描方式说明

- **TCPing**：测量 TCP 握手延迟，基准值。
- **HTTPing**：测量 HTTP TTFB（Time To First Byte），延迟比 TCPing 高属正常现象。延迟阈值和渲染颜色已按倍率自动缩放，倍率仅为延迟等级参考值，非精确换算：
  - 无 TLS（HTTP 端口）：×1.3
  - 有 TLS（HTTPS 端口）：×4.0
- **非标优选的域名条目**：不区分 TCPing/HTTPing，固定按 HTTP 探测 `/cdn-cgi/trace`（3 次取最小值）；扫描方式选项仅对 IP/CIDR 条目生效，导出 CSV 的「扫描方式」列对域名行统一标记为 HTTPing。
- **域名探测的重试与超时**（与 cmliu/CF-Pages-BestCF 的浏览器测速逻辑对齐）：阶段一建连并读取 trace 参数，失败最多重试 3 次（合计 4 次），单次超时 3s；阶段二在同一连接上串行 3 次 GET 取最小值作为延迟。BestCF 默认单次超时为 500ms（可调至 10s），本项目固定 3s，因此弱网下两边"可用域名"数量会有差异：BestCF 超时调得越大、或浏览器走了 QUIC/HTTP3 时，测出的可用域名通常更多。
- **多域名一起优选（网页「粘贴列表」/ CLI -nsbfile）**：把常用的优选域名/节点域名（每行一个，也支持 IP / IP:端口 / CIDR 混排）一起粘贴进来测：每个域名独立探测并按延迟排序；配合「节点 SNI」可按节点真实路径（优选域名作 address + 节点 SNI）批量测。换网络（如切到联通）后哪些域名还活着、当前哪个最快，重跑一次即可看到，不用在客户端一个个试。

- **节点 SNI/探测域名（-nsbtracehost / 网页「节点 SNI（探测域名）」）**：默认探测走 `speed.cloudflare.com`（SNI/Host）；填入你的节点域名（Worker/Pages/Argo 绑定的自定义域）后，IP 条目按该 SNI/Host 探测，**优选域名条目则以优选域名作 address、SNI/Host 改用节点域名**——两种都与 vless+ws+tls 节点实际路径（address=优选 IP/域名 + host/SNI=节点域名）完全一致，通过的结果才真正能跑该节点，这是"TCPing 通但节点真延迟 -1"的主要解法（TCP 握手通过 ≠ 节点可用，SNI 层可能被单独干扰）。TCPing 与 HTTPing 模式均生效。

### 优选结果用于 vless/argo 节点（真延迟 -1 排查）

优选出的 IP/域名填进节点后客户端"真延迟 -1"但 TCP 测试通，社区验证过的常见原因与解法：

1. **探测路径与节点路径不一致**：把"IP 探测域名"填成节点域名重测（见上），或用 XIU2/CloudflareSpeedTest 的 `-httping -url https://你的域名/…` 方式优选。
2. **客户端三要素**：address 填优选 IP/域名，**host/SNI 与 path 保持节点域名不变**（只改 address；三处全改成 IP 会导致 TLS 校验失败）。
3. **端口**：CF HTTPS 仅支持 443/2053/2083/2087/2096/8443（80 系为 80/8080/8880/2052/2082/2086/2095）；非 443 变体建议只加在 IP 上，优选域名在非 443 端口常不通。
4. **workers.dev 域名**：国内已被 SNI 封锁，务必绑定自定义域名；部分客户端未开 TLS 分片（fragment）时 workers 域的 443 系节点不可用，开启分片后可用。
5. **移动网络整批超时**：尝试 0-RTT（path 加 `/?ed=2560`）、开启 TLS 分片、加 2053/8443 端口变体、或换用 XHTTP 传输。
6. **Mux**：vless+ws 节点在客户端开 Mux 会造成真延迟 -1 或连接失败，关闭再试。
7. **并发过高**：HTTPing 优选本质是网络扫描，并发太大会被运营商/Cloudflare 临时限制，可用 IP 越来越少——降低并发重测。
8. **真延迟测试 URL 在 CF 上**：若客户端把测试 URL 设为 `cp.cloudflare.com` 等 CF 域名，而节点是 Worker 出口（Worker 无法直连 CF 自家 IP），需配置可用 ProxyIP，否则整批 -1。

### 官方优选

1. 选择 IPv4 或 IPv6。
2. 设置测试端口、扫描并发、延迟阈值。
3. 点击“开始扫描与测试”。
4. 扫描完成后选择数据中心继续详细测试。
5. 在详细测试结果中可单点测速或批量测速。

### 非标优选

1. 切换到“非标优选”。
2. 上传 txt/csv，或填写网络 URL（二选一）。
3. 设置备用端口、并发、TLS、结果上限、测速线程、测速阈值等参数。
4. 点击“开始扫描与测试”。
5. 在结果表格查看、筛选、导出或上传。

非标输入推荐格式：

```text
1.2.3.4 443
5.6.7.8 8443
2606:4700::1111 443
1.1.1.1
```

未提供端口时会使用备用端口；备用端口默认随 TLS 模式自动选择，关闭 TLS 为 80，开启 TLS 为 443。

## 测速地址

默认测速地址为 `auto`，表示由后端自动选择内置测速源。

启动时会对全部内置测速地址和已输入的自定义测速地址做可用性测试（小体积探测），自动选择时跳过不可用地址；若全部不可用则回退 CF 官方地址。Web 端会把测试结果同步到测速地址下拉框，不可用项会标注「不可用」。

Web 下拉项：

- 自动选择
- Cloudflare
- CM提供
- 移动专属
- 手动输入

CLI 可通过 `-offurl`/`-nsburl` 指定：

```bash
./cfdata-linux-amd64 -cli -offurl auto
./cfdata-linux-amd64 -cli -offurl speed.cloudflare.com/__down?bytes=99999999
./cfdata-linux-amd64 -cli -offurl https://example.com/file.bin
```

说明：测速只读取响应字节流计算速度，不会把测速文件保存到本地。

## 常用参数

```text
-cli              启用 CLI 模式
-mode             official 或 nsb
-scanmode         扫描方式：tcping（默认，TCP 握手延迟）或 httping（HTTP TTFB，延迟比 tcping 高属正常，不同模式数据不可对比）
-offthreads       官方扫描并发数
-nsbthreads       非标扫描并发数
-offport          官方测试/测速端口
-offdelay         官方延迟阈值，单位毫秒
-nsbdelay         非标延迟阈值，单位毫秒；0=不筛延迟
-offurl           官方测速下载地址，默认 auto
-nsburl           非标测速下载地址，默认 auto
-dns              自定义 DNS 服务器
-debug            调试日志等级：false、error、all
-skipgeo          跳过地区/代理环境验证（启动时不再提示代理警告）
-out              输出文件名（官方/非标通用），默认 cfdata-results
```

非标常用参数：

```text
-nsbfile          本地输入文件
-nsbsourceurl     网络输入 URL
-nsbtracehost      非标 IP 探测域名；默认 speed.cloudflare.com，填节点域名则按节点真实 TLS+HTTP 路径探测（优选结果可直接用作该节点地址）
-nsbfallbackport  非标输入缺省端口；不传时随 TLS 自动使用 443/80
-nsbtls           非标是否启用 TLS
-nsbspeedtest     非标测速线程数，0 表示不测速。多 IP 并发影响实际速度，需要准确应设为 1
-nsbresultlimit   非标延迟测试结果上限
-nsbspeedmin      非标测速合格阈值，单位 MB/s
-nsbspeedlimit    非标测速合格结果上限
-relink           链路复验开关（默认开启）；扫描完成时对结果做真实链路验证，不可用的候选将被剔除
-relinkhost       链路复验探针域名；默认使用内置公共探针，配合 -relink 开关使用
-proxy            管理面代理地址（支持 socks5://、socks5h://、http://、https://）；下载 ASN 库/locations、版本检查、GitHub/订阅上传走此代理，扫描测速不受影响；留空走系统环境变量代理
```

完整参数可运行：

```bash
./cfdata-linux-amd64 -h
```

## 本地缓存

Web 右上角设置菜单提供“恢复全部默认配置”，会清理本地缓存文件，例如 `ips-v4.txt`、`ips-v6.txt`、`locations.json`、ASN 数据库等。任务运行中不会直接清理，避免影响测试。

## 免责声明

本程序仅限用于学习与研究目的。请在下载后24小时内自行删除。使用本程序时，应自行遵守所在地区的法律法规。作者不对使用本程序所产生的任何后果承担责任。下载或使用本程序即视为已阅读、理解并同意上述声明。

## 致谢

- TG 频道：[CF中转IP](https://t.me/CF_NAT)
- GitHub：[Kwisma/iptest](https://github.com/Kwisma/iptest)

## License

Copyright (C) 2026 PoemMisty

This project is licensed under the GNU General Public License v3.0 or later.
See the LICENSE file for details.
