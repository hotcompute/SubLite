# 下级订阅与设备接口草案

本文用于评审。当前版本仅提供已有的订阅下载、设备分发和下载统计。下述 v1 管理接口与回报接口是预留协议。

## 已有接口

| 接口 | 调用方 | 用途 |
| --- | --- | --- |
| POST /api/link | 已登录管理员 | 按订阅 ID 及可选设备 ID 取得现有签名链接 |
| POST /api/downloads | 已登录管理员 | 查询订阅近 30 天按设备、客户端和格式聚合的成功拉取 |
| GET /api/state 与 POST /api/state | 已登录管理员 | 读取及按工作区修订号保存设备名单与订阅配置 |
| GET /s/{signedPath} | 链接持有人 | 拉取现有配置，单设备链接继续支持撤销 |

下载统计表示配置成功下发。实际节点使用、客户端应用配置和网络连接状态由未来的回报接口记录。

## 稳定标识

- subscriptionId 为管理端当前订阅 ID。现有 downloadId（若存在）或原订阅 ID 用作持久归属键。链接轮换通过该归属键关联原下载记录。
- deviceId 沿用已分发的设备 UUID。设备必须属于当前订阅。共享链接的拉取继续使用共享分类。
- nodeId 使用节点 UID。下发给设备的节点引用验证订阅范围，回报只接受已分配给该设备的引用。服务端保留配置修订到节点成员的映射，以便接收近期旧配置的回报。

## 预留的管理员接口

接口位于管理域名，继续走 Cloudflare Access 与管理员校验。写请求沿用工作区修订号的并发保护。

| 方法与路径 | 请求 | 响应 |
| --- | --- | --- |
| GET /api/v1/subscriptions/{subscriptionId}/devices | 可选分页游标 | 设备摘要、配置修订、下载统计摘要、回报状态 |
| POST /api/v1/subscriptions/{subscriptionId}/devices | name、expectedRevision | 新设备摘要及工作区修订 |
| PATCH /api/v1/subscriptions/{subscriptionId}/devices/{deviceId} | name、enabled、assignedNodeIds 中要更新的字段及 expectedRevision | 设备摘要及新工作区修订 |
| POST /api/v1/subscriptions/{subscriptionId}/devices/{deviceId}/revoke | expectedRevision | 撤销结果及新工作区修订 |
| POST /api/v1/subscriptions/{subscriptionId}/devices/{deviceId}/report-credentials | expectedRevision、有效期 | 一次性出示的设备回报凭据及到期时间 |

设备下发配置可在后续按管理端设置的 assignedNodeIds 收窄。更新方式为设备下一次主动拉取。设备回报可携带最后应用的 configRevision，管理端依据该值区分「待更新」和「已应用」。

## 预留的设备回报接口

订阅域名上的 POST /api/v1/device-reports 由用户主动启用的客户端集成调用。使用单独的、仅限该设备写入回报的 Bearer 凭据。撤销设备同时使设备回报凭据失效。

请求示例，所有 ID 均为占位值。

~~~json
{
  "eventId": "00000000-0000-4000-8000-000000000001",
  "observedAt": "2026-12-29T00:00:00Z",
  "configRevision": 12,
  "nodeUsage": [
    {
      "nodeId": "example-node",
      "connections": 2,
      "bytesSent": 1024,
      "bytesReceived": 4096
    }
  ],
  "linkStatus": {
    "configFetch": "ok",
    "connection": "ok",
    "activeNodeId": "example-node",
    "latencyMs": 81
  }
}
~~~

服务端从凭据确定订阅和设备归属。以 deviceId 与 eventId 组成幂等键，重试同一批次沿用相同事件 ID。时间采用 UTC，计数是该批次内的汇总量。configFetch 与 connection 分别取 ok、failed 或 unknown，连接状态为设备声明。

成功接收返回 202，凭据无效返回 401，设备已撤销返回 403，非法字段返回 422，速率超限返回 429。采用有限批量的汇总回报。传输范围只包括节点 ID、计数、可用性、时间和配置修订。下发链接、节点地址、访问目的地、请求正文和节点凭据留在设备端。系统没有接入的客户端显示「未接入回报」。
