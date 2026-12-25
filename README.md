# SubLite

个人订阅管理面板。手机或电脑打开浏览器，导入机场地址或节点，勾选线路，生成客户端订阅。首次启动为空，不在网页内测速；节点真实延迟由客户端检测。

[下载源码 ZIP](https://github.com/hotcompute/SubLite/archive/refs/heads/main.zip) · [使用指南](https://github.com/hotcompute/SubLite/blob/main/USAGE.md) · [免费额度测算](https://github.com/hotcompute/SubLite/blob/main/QUOTA.md) · [反馈问题](https://github.com/hotcompute/SubLite/issues)

## 选择部署方式

| 功能 | [Cloudflare 部署](https://github.com/hotcompute/SubLite/blob/main/Cloudflare.md) | [VPS 部署](https://github.com/hotcompute/SubLite/blob/main/VPS.md) |
| --- | --- | --- |
| 登录 | Access 单邮箱 + Worker 校验 | 随机密码 + HTTPS |
| 工作区 | D1 加密存储，自动保存 | 浏览器临时数据，手动备份 |
| 订阅 | 私密链接、定时拉取、格式转换 | 本地处理和文件导出 |
| 适合 | 多设备同步 | 只在本机处理节点 |

### 推荐使用 Cloudflare

准备一个由 Cloudflare 托管的域名，安装 [Node.js 24 LTS](https://nodejs.org/en/download)。下载 ZIP 并解压，在包含 setup.mjs 的目录打开终端执行

```sh
node setup.mjs
```

按提示登录并创建一个 [Access 自托管应用](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)。脚本完成安装、构建、测试、数据库初始化、密钥生成、域名绑定和定时任务配置。[逐步操作说明](https://github.com/hotcompute/SubLite/blob/main/Cloudflare.md)

### VPS 本地处理模式

在独立 Debian 或 Ubuntu 主机上，将域名指向服务器，在解压目录执行

```sh
sudo bash install.sh
```

## 第一次使用

1. 点「添加订阅或节点」。粘贴订阅网址后确认机场名称，或者直接粘贴节点、Base64 内容或上传文件。云端拉取失败时，可以选择「尝试本地更新」。
2. 勾选需要的节点，点击「一键生成」。在云端复制完整链接到客户端。
3. 需要分流时打开「规则管理」，选择与目标客户端匹配的规则，调整顺序和出口，再检查导出结果。

机场、节点和订阅的名称都可以直接点开改。云端会自动保存，VPS 版只在当前页面保留修改。需要手动替换整批节点时，请先看[导入与更新](USAGE.md)。

## 项目结构

| 文件 | 用途 |
| --- | --- |
| SubLite.html | 管理面板、内嵌转换库和 CSP；`codec-start` 至 `codec-end` 由构建生成 |
| formats.mjs · links.mjs · state.mjs | 节点解析、格式转换、订阅解析、状态校验和更新调度 |
| worker.mjs · api.mjs · reader.mjs | Cloudflare Worker、管理接口、签名订阅和浏览器本地读取 |
| browser.mjs · build.mjs | 浏览器入口、内嵌代码、CSP 哈希和 `public/bundle.mjs` 构建 |
| server.mjs · install.sh · compose.yaml · Caddyfile | VPS 本地处理模式 |
| setup.mjs · deploy.mjs · release.mjs · schema.sql | Cloudflare 安装、升级、发布保护和 D1 初始化 |
| server.test.mjs · cloud.test.mjs | Node 回归测试 |
| USAGE.md · Cloudflare.md · VPS.md · QUOTA.md | 使用指南、部署说明和免费额度测算 |
| EXPORT-CLIENTS.md | 各客户端节点参数拼接方式、能力差异和出处链接 |

## 维护

使用 Node.js 24 及 npm，运行 `npm ci --ignore-scripts` 后执行 `npm test`。提交前检查差异。禁止提交真实配置、备份、密钥和访问日志。反馈时使用 example.com 和虚构的节点信息。
