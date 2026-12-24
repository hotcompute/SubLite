# Cloudflare 部署

首次打开没有节点、机场或订阅。刷新前请备份，D1 仅保存管理端访问记录。当前不提供托管订阅 URL。本方式不需要 VPS、KV 或 Docker。

## 1. 准备

在自己的电脑上解压私有代码，进入含 package.json 的项目根目录。安装 Node.js 24 和 npm。需要已托管在 Cloudflare 的域名以及 Workers、D1 和 Zero Trust 管理权限。选择一个未被占用的子域名，例如 panel.example.com。不要覆盖现有 DNS 记录。项目使用固定 Worker 名 sublite-panel、数据库名 sublite-audit，如果同名资源属于其他项目请停止。

## 2. 先保护管理域名

1. 在 Cloudflare Zero Trust 的身份验证设置中启用 One-time PIN 邮件验证码。
2. 进入 Access → Applications，添加 Self-hosted 应用。主机填面板完整域名，不限定路径，覆盖整个域名及 /api/audit。
3. 创建 Allow 策略，Include 选择 Emails，只填写自己的管理员邮箱。不使用 Everyone 或 Bypass。保存并复制应用的 Audience 标签 AUD。
4. 找到组织的团队域名，例如 myteam.cloudflareaccess.com。后续只需输入 myteam。确保浏览器不会拦截验证邮件。

参考 [Access 邮件验证](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/) 和 [验证 Access JWT](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)。

## 3. 首次部署

在项目根目录逐行运行。登录时在浏览器选择正确账号，确认 Wrangler 输出的账号。不要发送登录凭证给他人。

```bash
npm install
npx wrangler login
npx wrangler whoami
npx wrangler d1 create sublite-audit
npm run cf
```

若已为本项目创建过数据库，跳过 create，用 `npx wrangler d1 list` 找到原 UUID。部署工具按顺序询问域名、团队名前缀、AUD、管理员邮箱、D1 UUID。自动写入本机 wrangler.json、初始化远程表并部署 Worker，绑定自定义域名。它不会创建 Access 策略。部署工具将 SubLite.html 复制到专用 public 目录。该目录仅用于发布，切勿放入其他文件。关闭 workers.dev 和预览地址，所有静态请求先经过 Worker。

## 4. 验证

用未登录的隐私窗口访问 https://panel.example.com/ 。应首先看到 Access 登录。输入允许的邮箱和验证码后进入面板。打开「登录与操作记录」查看服务端记录。若未授权就能看到面板，立即停用域名绑定并检查 Access、路由和静态资源设置。

- 403 通常需核对域名、团队、AUD、邮箱和 Access 策略。不要关闭鉴权来排错。
- 503 核对 D1 绑定和表结构，或静态资源文件是否存在。
- 真实登录成功与失败以 [Access authentication logs](https://developers.cloudflare.com/cloudflare-one/insights/logs/dashboard-logs/access-authentication-logs/) 为准。上游拒绝不会到达 Worker。D1 仅记录验签后的应用访问，按用户标识和签发秒去重。记录不含原始令牌或邮箱。每日 UTC 03:15 清理超过 30 天的记录，Access 自身留存策略独立。
- 退出可访问管理域名的 /cdn-cgi/access/logout 。检查隐私窗口再次访问是否要求认证。

## 5. 更新和回滚

保留本机 wrangler.json，更新项目后重新执行 npm install 和 npm run cf。表初始化为幂等操作。配置变更时编辑本地 wrangler.json 后再部署。不要将它、.wrangler 或部署密钥提交到 GitHub。回滚时在 Workers 控制台选择前一部署版本，并确认 D1 表兼容。停用时先解绑管理域名，确认无法访问后再撤销 Access 应用。不要误删审计数据库。
