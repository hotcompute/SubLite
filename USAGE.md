# 从空工作区到第一条订阅

[项目首页](https://github.com/hotcompute/SubLite) · [Cloudflare](https://github.com/hotcompute/SubLite/blob/main/Cloudflare.md) · [VPS](https://github.com/hotcompute/SubLite/blob/main/VPS.md)

## 导入与更新

在云端打开「添加机场」，或把单条 HTTPS 订阅地址粘贴到「导入节点」，确认机场名称并保存。保存后自动拉取。看到「待检测」即表示已导入，面板不会自动连接节点。

| 来源 | 识别内容 |
| --- | --- |
| [Mihomo](https://wiki.metacubex.one/config/proxy-providers/content/) | YAML 或 JSON 的 `proxies`、顶层节点列表、内联 `payload`，云端支持同源 HTTP 类型的 `proxy-providers` |
| [sing-box](https://sing-box.sagernet.org/configuration/outbound/) | `outbounds` 中的代理出站，忽略选择器、测速组、直连和阻断 |
| [Xray](https://xtls.github.io/config/outbound.html) | `protocol` 和 `settings`，支持常用平铺配置、旧版 `vnext`、`servers`、多用户和部分 `streamSettings` |
| 文本与文件 | 逐行 URI、同一行用空格等分隔的链接、Base64、URL 安全 Base64、JSON 数组和常用节点列表封装 |

机场地址要求公网 HTTPS 域名，可用 443 或 1024–65535 端口。配置只有节点集引用时，请使用原始订阅地址。云端仅自动请求同协议、域名、端口的下一层节点集，最多 6 个，不跟随跳转、不加载远程规则、脚本或本机路径。跨域节点集需核实后单独添加。导入提取节点定义，不执行原配置的过滤、重命名和策略组逻辑。文件或粘贴内容不会自行联网，VPS 和本地模式请导入含节点的实际文件。

新机场默认使用保存时的浏览器 User-Agent，也可选择 Mihomo、sing-box、Xray 标识预设，或在最后一项填写自定义值。预设是请求头模板，不代表实际运行相应核心。原有机场继续沿用保存的标识。更改 UA 不会改变云端请求的出口 IP，也不保证解决 HTTP 403。

遇到错误先看机场列表的失败原因。如果返回网页，确认地址是订阅地址且没有过期，必要时调整 User-Agent。只分享脱敏后的错误提示，完整地址等同于访问凭据。导入后核对节点数与跳过数。单次机场拉取总量上限 1 MB，工作区明文上限 1.3 MB、24 个来源、2500 个节点，先达到的限制生效。

个人使用建议全局每天更新一次，机场选择跟随全局。服务器每个 UTC 整点检查一次，通常在设定时间后 0–59 分钟执行。每轮最多处理 8 个到期来源，积压时优先处理最久未尝试的来源。时区按保存时浏览器偏移计算。刷新失败保留上次节点。

## 生成和分享

在「节点管理」选择节点组合，点击「一键生成」。在「订阅管理」选择格式并复制链接，粘贴到客户端的远程订阅入口。链接持有人能读取节点凭据，泄露后立即停用或删除并新建，必要时在来源端更换凭据。重新启用原订阅会恢复原链接。

| 输出 | 使用建议 |
| --- | --- |
| URI、Base64 | 通用节点清单，分流由客户端管理 |
| Mihomo / Clash、Stash | 检查 YAML 中的代理组、规则和兜底出口 |
| Xray | 使用支持完整 JSON 的客户端，并自行提供入站 |
| sing-box | 检查 JSON 中的出站和路由，按客户端版本验证 |
| Surge、Shadowrocket、Quantumult X、Loon | 使用对应格式，确认客户端支持节点协议和规则语法 |

转换只覆盖部分协议参数，无法转换的节点可能跳过。首次导入请核对节点数量、分流和实际连接，保留原配置。

## 规则、测速与审计

从「规则管理」选择适配目标格式的预置规则或导入可信规则。为规则指定出口，拖动调整顺序，具体规则放在宽泛规则前面。冲突检查不能判断远程规则的全部内容。外部规则可能由客户端自行下载。

手动测速前在本机客户端选中线路，让测速域名通过该线路。数值表示浏览器经当前网络发起请求的耗时，无法证明列表中每个节点都可用。超时后先复测再删除。

「系统设置」可查看登录和操作记录。云端保留近 30 天，Access 在面板前拦截的请求请在 [Zero Trust](https://one.dash.cloudflare.com/) 查看。浏览器本页记录会在刷新后清空。备份可能包含完整凭据，请加密保管。

## 默认智能分流

新建快捷订阅自动带上 21 组内置域名规则，无需下载远程规则。旧订阅请点「订阅管理 → 智能分流 → 替换并保存」，然后在客户端刷新原链接。此操作覆盖该订阅之前的规则和出口分配，建议先备份。只想改一组时请用「修改」。

| 类别 | 默认策略 |
| --- | --- |
| ChatGPT、Claude、Gemini、Copilot、其他海外 AI | 分组跟随 「节点选择」 |
| Netflix、Disney+ / Hulu、YouTube、Prime Video、Max、Spotify、TikTok、Twitch | 每组可单独选择线路 |
| Telegram、社交、开发、Google、游戏 | 分组跟随 「节点选择」 |
| Apple、国内影音、国内常用网站 | 直连 |
| 其他流量 | 「节点选择」 |

例如在客户端将 ChatGPT 切换到一个节点，将 Netflix 切换到另一个节点，其余保持「节点选择」 即可。Gemini 等细分域名优先于通用 Google 规则。规则只覆盖所列常用域名，无法识别全部共享 CDN 或纯 IP 连接，也不保证地区可用性。URI 和 Base64 保持纯节点输出。

## 客户端选线

在「节点选择」中可以切换「自动选择」「手动选择」，也能直接指定单个节点。服务分组默认跟随「节点选择」。比如只想让奈飞固定走新加坡，在「奈飞」里直接选该节点即可。

- 旧链接无需重建。客户端刷新原订阅即可获得新分组。旧策略名变更后，部分客户端需要重新选择出口。
- 自动选择按延迟测试结果切换，配置间隔为 600 秒，容差为 80 毫秒。客户端可能按需、延迟或在启动时执行。测试网址由客户端或配置决定。延迟低不代表带宽高或能解锁某一服务。
- 在「订阅管理」点「关闭自动测速」并更新客户端订阅，即可移除测速组。仅切换到手动选择时，客户端仍可能在后台测试。面板内的手动检测是独立功能。
- 自动测速会消耗客户端及节点流量。默认使用客户端原生功能，不安排 Worker 逐个探测节点。URI 和 Base64 无法携带策略组。

## 节点编辑

「节点管理 → 编辑」可改名、修改服务器和端口、凭据及协议参数，支持增删键值对。修改整条链接后点「解析链接并替换表单」。输入已解码的值，如路径 /live?a=b，保存时自动编码。特殊字符只编码一次，原始加号保留为加号。切勿分享含凭据的截图。

本地名称会写回 URI 片段、VMess 的 ps 或 SSR 的 remarks。机场更新时，按原始连接参数匹配并保留修改；上游更换凭据或服务器后可能成为新节点，需重新核对组合。编辑时显示每种格式的转换结果，遇到无法转换的字段，优先使用原始链接。格式检查不代表已连接服务器。

### 兼容范围

- 常见 VLESS、VMess、Trojan、Shadowsocks、Hysteria 2、TUIC、AnyTLS、HTTP(S) 和 SOCKS 链接按目标适配。各客户端对传输、插件和 TLS 的支持有差异。VMess 支持 Base64 JSON 和常见 URI，SS 支持 SIP002 和旧版整体编码。
- SSR、Hysteria 1 和 WireGuard 链接仅做基础拆解及原始链接输出。非标准分享方言、嵌套扩展、复杂插件或部分传输可能不兼容。未知查询参数在原始链接中保留，不强行映射到其他协议。原生导出跳过不兼容节点并显示部分原因。无兼容节点时停止生成。
- 默认保留来源的证书验证设置。跳过验证有中间人攻击风险，导出时会提示。新版 Xray 已移除 allowInsecure，导出仍验证证书，自签名节点可能连接失败。勾选订阅中的「严格证书验证」可以排除此类节点。
- 默认按节点名称过滤官网链接、剩余流量和到期公告。误判时在订阅修改页关闭「过滤机场广告与流量公告」。不删除原始节点。
- Shadowrocket 使用兼容配置语法，需在实际客户端核对，尤其是策略组、认证和传输。客户端版本变化可能影响行为。

### 协议与配置参考

分享格式参考 [Xray 的 VLESS 与 VMess 提案](https://github.com/XTLS/Xray-core/discussions/716)、[v2rayN 的 VMess JSON](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link)、[Shadowsocks SIP002](https://shadowsocks.org/doc/sip002.html) 和 [Hysteria 2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/)。

策略组与节点参考 [Mihomo](https://wiki.metacubex.one/en/config/proxy-groups/url-test/)、[Stash](https://stash.wiki/en/proxy-protocols/proxy-groups)、[sing-box](https://sing-box.sagernet.org/en/docs/configuration/outbound/urltest/)、[Surge](https://manual.nssurge.com/policy-groups/url-test.html)、[Loon 策略组](https://nsloon.app/docs/Policy/policygroup/)、[Loon 节点](https://nsloon.app/en/docs/Node/) 和 [Quantumult X 示例](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)。

## 地区选线与故障转移

在节点名称中使用地区名称、旗帜或 HK01、JP02 等标识。导出按可用节点建立香港、日本、新加坡、台湾、美国、韩国、英国、德国、加拿大和澳大利亚的非空分组。地区由名称推断，不查询 IP。分流规则的目标可以直接选择「香港自动」或「故障转移」。关闭客户端测速后，这类规则固定使用原组的首个可用成员。

- Mihomo 使用原生 fallback，按节点排列顺序选取可用线路。
- sing-box 用高容差 URLTest 尽量保持当前线路。线路恢复后不保证按优先级回切。
- Xray 导出适用于新版核心的 JSON，包含出站、内嵌路由和客户端 observatory。客户端需自行提供入站并支持导入完整配置。自动组和故障组都走 leastPing，探测不到可用节点时回退到组内首个成员，没有 Clash 式的手动菜单。关闭探测后默认走首个节点。只支持 URI 的客户端无法加载这套策略。Xray 格式请使用内嵌规则。
- 探测间隔默认十分钟。实际切换时间取决于客户端的调度、连接状态和探测超时。旧连接不保证无缝迁移。

## Hysteria 2 端口跳跃

编辑节点时可在端口栏输入 `443,20000-40000`，也可保留主端口并在参数栏填写 `mport`、`ports` 或 `server_ports`。后者指定完整跳跃集合，主端口需要参与时请显式列出。请勿填写互相冲突的范围。间隔支持 `hopInterval`、`hop-interval`、`hop_interval`，默认 30 秒，可填写 5–86400 秒，例如 `30s` 或 `1m`。服务端需已将这些 UDP 端口转发到同一个 HY2 服务。

Mihomo 使用 ports，sing-box 使用 server_ports，新版 Xray 使用 Hysteria 2 和 finalmask 中的 udphop。旧版核心可能无法识别这些字段。客户端不支持的选项可能导致该节点被跳过，请查看导出提示。不要通过删除证书指纹或关闭证书校验解决兼容问题。
