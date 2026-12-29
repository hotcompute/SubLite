# SubLite 导出格式与节点参数拼接说明

本文单独记录各客户端支持的节点类型、参数拼接方式和字段含义，供维护导出器时核对。资料核对时间：2026-12。客户端版本更新可能改变支持范围，以各项目当前官方文档和实际客户端为准；Shadowrocket 为闭源客户端，其配置语法主要参考官方群组维护手册和社区解析结果。

## 导出策略

SubLite 导出时按以下顺序判断：

1. 客户端不支持该协议或传输方式：跳过节点，并显示明确原因。
2. 缺少节点运行必需字段（地址、端口、认证、TLS/REALITY、传输路径、服务名等）：跳过节点。
3. 客户端不支持可选字段：忽略字段并在导出提示中列出。
4. 客户端不支持证书指纹、vcn、ECH 等安全验证字段：忽略字段并给出安全提示，不自动开启跳过证书验证。

部分客户端原生支持 Base64 分享链接订阅。对这些客户端，完整的 `Base64` 导出通常比手写客户端配置更能保留原始参数。

## Base64 / URI 订阅

通用格式为每行一条协议分享链接，再整体进行 Base64 编码：

```text
vless://uuid@example.org:443?encryption=none&security=tls&sni=example.org&type=ws&path=%2Fws#节点
trojan://password@example.org:443?sni=example.org#节点
hysteria2://password@example.org:443?sni=example.org&obfs=salamander&obfs-password=...#节点
```

Base64 只负责编码，解码后每条链接仍须符合对应协议的 URI 规则。`Base64` 导出不包含策略组和分流规则。

客户端支持情况：

| 客户端 | Base64/URI 订阅 | 说明与出处 |
| --- | --- | --- |
| Shadowrocket | 支持 | 原生 `Subscribe` 类型可读取 Base64 编码分享链接列表；[Shadowrocket 手册](https://github.com/LOWERTOP/Shadowrocket)、[订阅格式说明](https://3m-ui.top/en/guide/subscription-formats) |
| Loon | 支持 | 作者节点文档写明节点订阅可包含标准节点、常见 URI、整份 Base64 编码内容或分段配置；[Loon 节点文档](https://github.com/loon0x00/loonmanual/blob/master/docs/cn/node.md) |
| Mihomo / Clash | 作为 `proxy-providers` 内容支持 | 官方文档支持 `yaml` / `uri` / `base64` 三种 provider 内容格式；[Proxy Providers Content](https://wiki.metacubex.one/en/config/proxy-providers/content/) |
| Quantumult X | 原生不直接支持 | 需要资源解析器把其他订阅格式转换为 QX 格式；[QX 官方 sample.conf](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)、[QX 资源解析器](https://github.com/KOP-XIAO/QuantumultX/blob/master/Scripts/resource-parser.js) |
| Surge / Stash / sing-box / Xray | 不作为主订阅格式 | 使用各自的 Profile、YAML 或 JSON 配置格式 |

## URI 分享链接

### VLESS / VMess / Trojan

标准结构：

```text
vless://<uuid>@<host>:<port>?<query>#<name>
trojan://<password>@<host>:<port>?<query>#<name>
vmess://<base64(JSON)>
```

常用查询参数：

- `type`：`tcp` / `raw` / `ws` / `grpc` / `xhttp` 等
- `security`：`none` / `tls` / `reality`
- `sni` / `peer` / `servername`：TLS 或 REALITY 名称
- `host` / `path` / `serviceName` / `authority` / `mode`：传输参数
- `flow`：`xtls-rprx-vision`
- `fp`：客户端 uTLS 指纹
- `pbk` / `sid` / `spx` / `pqv`：REALITY 参数
- `pcs` / `vcn` / `ech`：证书指纹、证书验证名称、ECH 配置
- `allowInsecure` / `insecure` / `allow_insecure`：跳过证书验证
- `quicSecurity` / `key`：仅 QUIC 传输使用；非 QUIC 传输时通常为默认 `none`
- `packetEncoding`：`xudp` / `packetaddr`

出处：

- [XTLS VMessAEAD / VLESS 分享链接提案](https://github.com/XTLS/Xray-core/discussions/716)
- [v2rayN VMess 分享链接说明](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link)
- [v2rayN BaseFmt 参数实现](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs)
- [v2rayN VLESSFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/VLESSFmt.cs)

### Shadowsocks

```text
ss://<base64(method:password)>@<host>:<port>#<name>
ss://<base64(method:password)>@<host>:<port>/?plugin=...#<name>
```

常见插件参数：`obfs-local` / `simple-obfs`（`obfs=http|tls`、`obfs-host`）、`v2ray-plugin`（`mode=websocket`、`tls`、`host`、`path`、`mux`）。

出处：[Shadowsocks SIP002](https://shadowsocks.org/doc/sip002.html)

### Hysteria 2

```text
hysteria2://<password>@<host>:<port>?sni=...&insecure=...&obfs=salamander&obfs-password=...&mport=...#<name>
```

常用参数：

- `sni` / `peer`
- `insecure` / `allowInsecure`
- `obfs`、`obfs-password` / `obfs_password`
- `mport` / `ports` / `server_ports`
- `hopInterval` / `hop-interval` / `hop_interval`
- `up` / `down`
- `pinSHA256`、`pcs`
- `alpn`

出处：[Hysteria 2 URI Scheme](https://v2.hysteria.network/docs/developers/URI-Scheme/)、[Hysteria 2 客户端配置](https://v2.hysteria.network/docs/advanced/Full-Client-Config/)

## Mihomo / Clash

Mihomo 配置文件包含本地运行所需的基础字段（`mixed-port: 7890`、`allow-lan: false`、`mode: rule`、`log-level: info`），不写入外部控制端口；代理客户端若自行管理端口会覆盖这些默认值。VLESS 示例字段：

```yaml
proxies:
  - name: example
    type: vless
    server: example.org
    port: 443
    uuid: ...
    flow: xtls-rprx-vision
    tls: true
    servername: example.org
    client-fingerprint: chrome
    reality-opts:
      public-key: ...
      short-id: ...
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: example.org
```

常用映射：

| 概念 | Mihomo 字段 |
| --- | --- |
| TLS 名称 | `servername` / `sni` |
| 客户端指纹 | `client-fingerprint` |
| 证书指纹固定 | `fingerprint` |
| 验证名称 | `name-cert-verify` |
| ECH | `ech-opts: {enable: true, config: ...}` |
| REALITY | `reality-opts: {public-key, short-id, support-x25519mlkem768}` |
| gRPC | `network: grpc`、`grpc-opts.grpc-service-name` |
| XHTTP | `network: xhttp`、`xhttp-opts` |
| Hysteria2 | `password`、`ports`、`hop-interval`、`up`、`down`、`obfs`、`obfs-password`、`fingerprint` |

出处：[Mihomo 配置](https://wiki.metacubex.one/config/proxies/)、[VLESS](https://wiki.metacubex.one/config/proxies/vless/)、[TLS](https://wiki.metacubex.one/en/config/proxies/tls/)、[Proxy Providers Content](https://wiki.metacubex.one/en/config/proxy-providers/content/)

## Stash

Stash 使用 YAML，不支持 AnyTLS（官方协议列表未列出）。VLESS Reality 示例：

```yaml
- name: example
  type: vless
  server: example.org
  port: 443
  uuid: ...
  sni: example.org
  network: ws
  ws-opts:
    path: /ws
    headers:
      Host: example.org
  reality-opts:
    public-key: ...
    short-id: ...
    support-x25519mlkem768: true
```

TLS 与 Hysteria2 字段：

- `server-cert-fingerprint`：服务器证书 SHA256 指纹
- `ech-opts`：ECH 配置
- Hysteria2：`auth`、`obfs`、`obfs-password`、`ports`、`hop-interval`、`up-speed`、`down-speed`、`alpn`
- VLESS/VMess `packet-encoding: xudp|packetaddr`
- VLESS `client-fingerprint`

出处：[Stash 协议类型](https://stash.wiki/proxy-protocols/proxy-types)、[Stash TLS/证书指纹说明](https://stash.wiki/proxy-protocols/proxy-types#tls)

## sing-box

sing-box 使用 JSON `outbounds`。VLESS 示例：

```json
{
  "type": "vless",
  "tag": "example",
  "server": "example.org",
  "server_port": 443,
  "uuid": "...",
  "flow": "xtls-rprx-vision",
  "tls": {
    "enabled": true,
    "server_name": "example.org",
    "utls": { "enabled": true, "fingerprint": "chrome" },
    "reality": { "enabled": true, "public_key": "...", "short_id": "..." }
  },
  "transport": {
    "type": "ws",
    "path": "/ws",
    "headers": { "Host": "example.org" }
  }
}
```

常用字段：

- `tls.server_name`、`tls.insecure`、`tls.alpn`
- `tls.utls.fingerprint`
- `tls.reality.public_key` / `short_id`
- `tls.ech`（当前版本字段以官方文档为准）
- `packet_encoding`
- `transport.type=ws|grpc|xhttp`
- Hysteria2：`up_mbps`、`down_mbps`、`obfs`、`server_ports`、`hop_interval`

sing-box 1.15.0-alpha.7 起支持 HY2 整证书校验，导出将原始 SHA-256 指纹编码为 Base64，写入 `tls.certificate_sha256`。只有核心版本支持时才生成该字段。App 隐藏核心版本时可通过导出窗口显式选择兼容核心，链接附带 `sb-pin=1`。旧核心跳过这些节点，保留其他可用节点。Mihomo 的 `proxy-server-nameserver` 和 sing-box 的 `route.default_domain_resolver` 都使用客户端直连 DoH 解析节点域名。

出处：[sing-box Outbound](https://sing-box.sagernet.org/configuration/outbound/)、[sing-box TLS](https://sing-box.sagernet.org/configuration/shared/tls/)

## Xray

Xray 使用完整 JSON 配置。出站结构：

```json
{
  "protocol": "vless",
  "settings": { "address": "example.org", "port": 443, "id": "...", "flow": "xtls-rprx-vision", "encryption": "none" },
  "streamSettings": {
    "network": "ws",
    "security": "tls",
    "tlsSettings": {
      "serverName": "example.org",
      "fingerprint": "chrome",
      "alpn": ["h2", "http/1.1"],
      "pinnedPeerCertSha256": "...",
      "verifyPeerCertByName": "...",
      "echConfigList": "..."
    },
    "wsSettings": { "path": "/ws", "host": "example.org" }
  }
}
```

REALITY 使用 `streamSettings.security=reality` 和 `realitySettings`（`publicKey`、`shortId`、`spiderX`、`mldsa65Verify`）。gRPC 使用 `grpcSettings.serviceName`、`multiMode`、`authority`。

出处：[Xray 配置文档](https://xtls.github.io/config/)、[Xray TLS/REALITY](https://xtls.github.io/config/transports/tls.html)

## Surge

Surge Profile 使用 INI 行：

```ini
[Proxy]
Proxy-REALITY = vless, example.org, 443, username=uuid, flow=xtls-rprx-vision, sni=www.example.org, reality-public-key=..., reality-short-id=..., client-fingerprint=chromium-155
Proxy-WS = vless, example.org, 443, username=uuid, tls=true, ws=true, ws-path=/ws, ws-headers=Host:example.org
Proxy-HY2 = hysteria2, example.org, 443, password=pwd, sni=example.org, port-hopping="20000-20010", port-hopping-interval=30
```

主要字段：

- VLESS/VMess：`username`、`flow`、`tls=true`、`ws=true`、`ws-path`、`ws-headers`
- REALITY：`reality-public-key`、`reality-short-id`、`reality-mldsa65-verify`（REALITY 下不使用 `skip-cert-verify` / 证书固定）
- TLS：`sni`、`skip-cert-verify=true`、`alpn`、`client-fingerprint`、`server-cert-fingerprint-sha256`、`server-cert-verify-name`、`ech-config`
- gRPC：`grpc=true`、`grpc-service-name`、`grpc-mode=multi`、`grpc-authority`
- Hysteria2：`password`、`download-bandwidth`、`port-hopping`、`port-hopping-interval`、`salamander-password`、`alpn`

出处：[Surge VLESS](https://manual.nssurge.com/policies/vless.html)、[Surge Hysteria2](https://manual.nssurge.com/policies/hysteria2.html)、[Surge TLS](https://manual.nssurge.com/policies/tls.html)、[分享链接导入映射](https://manual.nssurge.com/policies/overview.html)

## Loon

Loon 节点示例：

```ini
[Proxy]
VLESS-Reality = VLESS, example.org, 443, "uuid", transport=tcp, flow=xtls-rprx-vision, over-tls=true, public-key="...", short-id=01234567, sni=www.example.org, tls-profile=chrome
HY2 = Hysteria2, example.org, 443, "password", skip-cert-verify=false, sni=example.org, udp=true, server-ports="20000-20010", hop-interval=30
```

主要字段：

- VLESS/VMess/Trojan：`transport=tcp|ws`、`path`、`host`、`over-tls=true`、`sni`、`skip-cert-verify`
- REALITY：`public-key`、`short-id`（与 `over-tls=true` 配合）
- 客户端指纹：`tls-profile`（官方示例值：`global`、`default`、`safari-ios18`、`safari-ios-26`、`chrome`、`chrome147`；社区反馈显示不要无条件强制 `chrome147`）
- 证书固定：`tls-cert-sha256`
- Hysteria2：`password`、`salamander-password`、`server-ports`、`hop-interval`、`download-bandwidth`、`alpn`

出处：[Loon 节点文档](https://github.com/loon0x00/loonmanual/blob/master/docs/cn/node.md)、[作者示例节点](https://github.com/Loon0x00/LoonExampleConfig/blob/master/Nodes/ExampleNodes.list)、[Loon URL Scheme](https://nsloon.com.cn/scheme)、[社区 tls-profile 讨论](https://github.com/sub-store-org/Sub-Store/issues/652)

## Quantumult X

Quantumult X 使用 `[server_local]` 行：

```text
[server_local]
vless=example.org:443, method=none, password=uuid, obfs=over-tls, tls-verification=true, reality-base64-pubkey=..., reality-hex-shortid=..., vless-flow=xtls-rprx-vision, tag=example
trojan=example.org:443, password=pwd, over-tls=true, tls-verification=true, tls-cert-sha256=..., tag=example
```

主要字段：

- TLS：`over-tls=true`、`tls-verification=true|false|域名`、`tls-cert-sha256`、`tls-host`
- REALITY：`reality-base64-pubkey`、`reality-hex-shortid`；开启 REALITY 时官方说明自定义 ALPN 和会话参数会被忽略
- VLESS：`method=none`、`password=uuid`、`vless-flow=xtls-rprx-vision`
- WebSocket：`obfs=ws|wss`、`obfs-uri`、`obfs-host`
- 官方示例未列出 Hysteria2 支持，应以当前客户端版本为准

出处：[Quantumult X 官方 sample.conf](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)、[官方资源解析器示例](https://github.com/crossutility/Quantumult-X/blob/master/resource-parser.js)

## Shadowrocket

Shadowrocket 闭源，没有完整的官方配置语法文档。其官方群组维护手册说明：

- 首页 `Subscribe` 原生支持 Base64 编码的分享链接列表，是导入完整节点参数的首选方式。
- 配置文件中的本地节点仅为兼容其他配置格式，不建议作为主要添加方式。
- 本地节点示例：`名称 = vless, 地址, 端口, password=..., tls=true, ...`；Hysteria2：`名称 = hysteria2, 地址, 端口, auth=密码, peer=..., alpn=h3`。
- 社区解析器对 VLESS REALITY 使用 `pbk`、`sid`，TLS 跳过验证使用 `allowInsecure=1`；这些属于社区经验而非官方完整规范。
- 证书指纹等无法从公开手册确认的参数，SubLite 会忽略并给出安全提示；需要保留全部参数时建议使用 `Base64` 导出。

出处：[Shadowrocket 手册（官方群组整理）](https://github.com/LOWERTOP/Shadowrocket)、[Shadowrocket 订阅格式说明](https://3m-ui.top/en/guide/subscription-formats)、[社区配置解析参考](https://deepwiki.com/LOWERTOP/Shadowrocket/4.2-supported-proxy-protocols)
