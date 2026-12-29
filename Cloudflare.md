# Cloudflare 安装与升级

[返回项目](https://github.com/hotcompute/SubLite) · [免费额度](https://github.com/hotcompute/SubLite/blob/main/QUOTA.md) · [首次使用](https://github.com/hotcompute/SubLite/blob/main/USAGE.md)

## 1. 准备

- 在 [Cloudflare 控制台](https://dash.cloudflare.com/) 确认根域名状态为 Active。检查 DNS 和 Workers 自定义域，确保 panel 和 sub 两个子域名空闲。已有记录请先停下，避免影响原服务。
- 在 [Zero Trust](https://one.dash.cloudflare.com/) 初始化团队，选择 Free，记下团队域名前缀。例如团队域名为 team-name.cloudflareaccess.com 时填 team-name。确认已启用[邮箱一次性验证码](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/)。
- 安装 [Node.js 24 和 npm](https://nodejs.org/en/download)，[下载并解压项目](https://github.com/hotcompute/SubLite/archive/refs/heads/main.zip)。在含 package.json 的目录打开终端。

## 2. 启动安装向导

```sh
node setup.mjs
```

浏览器授权 Wrangler，按提示选择账号并输入根域名，例如 example.com。授权可能覆盖账号下其他 Worker 和数据库，只在可信电脑上运行。不要把 API Token 发给任何人。

## 3. 配置一次 Access

打开向导给出的地址，按[官方步骤](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)进入 Access controls → Applications → Add an application → Self-hosted。

| 项目 | 填写内容 |
| --- | --- |
| 应用名 | SubLite Panel |
| Public hostname | panel.example.com，替换根域名，路径留空 |
| Policy | Allow → Include → Emails，仅填自己的完整邮箱 |
| 登录方式 | One-time PIN，建议会话 24 小时 |

保存后在应用详情复制 [Application Audience (AUD)](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)。不要对 sub 子域名或整个根域名套用此策略，否则客户端会收到登录页。

回终端输入团队前缀、AUD 和同一邮箱。复核账号和域名后输入 CREATE。脚本创建 sublite-panel、sublite-audit 和 DATA_KEY，关闭 workers.dev 与预览入口。无需手改配置或执行 SQL。

## 4. 验收和更新

- 打开终端输出的管理地址。无痕窗口应先看到 Access 登录页。登录后导入自己的节点，用客户端验证生成的完整链接。订阅域名首页返回 404 属正常现象。
- 结束临时授权可执行 `npx wrangler logout`。保管本地生成的 wrangler.json，其中含部署信息。DATA_KEY 仅在 Worker Secret 中，丢失后不能从数据库还原明文。定期从面板下载备份并加密保存。
- 升级前备份，下载最新版到新目录，执行相同命令，选中原账号，确认原域名并输入 UPDATE。不要删除原 Worker 或重建密钥。安装中断后若提示同名数据库，先核对资源归属和备份，脚本会停止覆盖。
- 访问 403 时核对团队前缀、AUD、邮箱和策略。更新超时或出现 CPU 超限时先减少节点、规则和单轮刷新量，查看 [Workers 控制台](https://dash.cloudflare.com/?to=/:account/workers-and-pages)。定时任务变更可能需要[数分钟传播](https://developers.cloudflare.com/workers/configuration/cron-triggers/)。


## 自有规则镜像

建立仅用于公开规则的 R2 Bucket，为该 Bucket 配置自有 HTTPS 域名。Bucket 仅发布生成的规则、校验清单和许可证。订阅和工作区继续由原 Worker 和 D1 分发。

在 GitHub 仓库配置 Actions Variables。

| 变量 | 值 |
| --- | --- |
| `SUBLITE_RULES_R2_BUCKET` | R2 Bucket 名称 |
| `SUBLITE_RULES_R2_ENDPOINT` | R2 S3 API 端点 |
| `SUBLITE_RULES_R2_PUBLIC_URL` | Bucket 自有域名的 HTTPS `/v1/` 目录 |

在 GitHub Actions Secrets 配置 `SUBLITE_RULES_R2_ACCESS_KEY_ID` 和 `SUBLITE_RULES_R2_SECRET_ACCESS_KEY`。使用只对该 Bucket 开放对象读写的 R2 凭证。

`Update public rule assets` 验证规则后发布到 `v1/releases/<manifest-sha256>/`，通过公共域名验证清单，再同步 `v1/` 目录。历史版本目录可用于回退。确认镜像可用之后，把同一 `/v1/` 目录设为生产 Worker 的普通变量 `RULE_MIRROR_URL`。默认订阅依旧内嵌基础 DNS 和分流规则。镜像地址只用于用户选用完整规则时导出，更新由 GitHub Actions 执行。

备用订阅域名单独绑定到同一 Worker，并设置 `SUB_BACKUP_HOST`。不要使用 R2 域名作为签名订阅域名。
