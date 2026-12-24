# SubLite

单管理员中文订阅工作台，兼容手机。全新打开时，机场、节点、订阅和操作历史均不预填。内置分流规则独立于用户数据。

### 选择部署方式

| 入口 | 身份验证与访问记录 | 启动 |
|---|---|---|
| [Cloudflare 部署](Cloudflare.md) | Cloudflare Access + D1 | 配置 Access 与 D1 后执行 `npm run cf` |
| [VPS 部署](VPS.md) | 随机密码 + SQLite | 上传项目后执行 `sudo bash install.sh panel.example.com` |

两种方式共享 SubLite.html，独立部署，不同步数据。无需把 GitHub 令牌写入脚本。

### 使用

1. 从首页导入 URI 文本，每行一个节点，或恢复本机备份。空行被忽略，重复链接按去除备注后的内容去重。
2. 在节点管理勾选条目，或从首页一键组合。待检测不代表可用，关闭的机场不会参与快捷组合。
3. 导出 URI 文本或 Base64。其他客户端选项目前只导出 SubLite 分流方案 JSON，不能直接当作原生配置。规则可排序，并指定节点或组。
4. 离开前使用「备份恢复」下载 JSON。节点和配置仅在本页内存中，刷新会清空。明文文件包含凭证，严禁提交到 Git 或上传给他人。

### 当前边界

机场地址与更新计划只登记，不会后台拉取。没有订阅 URL 托管、客户端原生转换和逐节点探测。可选手动测速只测当前浏览器到 Cloudflare 的 HTTPS 请求。登录与访问审计需部署后生效。请先在隔离环境验证身份控制。

### 开发

- VPS 使用 server.mjs、compose.yaml、Caddyfile 和 install.sh。
- Cloudflare 使用 worker.mjs、deploy.mjs、schema.sql 和 package.json。
- 使用 Node.js 24 执行 `node --test server.test.mjs`。修改页面脚本后须重算 CSP 哈希。
- 只提交源码。不要提交 .env、wrangler.json、数据库、私有备份、日志或生成的 public 目录。
