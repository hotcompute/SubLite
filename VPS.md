# VPS 一键部署

首次打开没有节点、机场或订阅。仅手动导入与导出，刷新前请备份。当前不提供托管订阅 URL。

## 1. 准备域名和服务器

推荐独立的 Ubuntu 22.04 / 24.04 或 Debian 12 服务器，支持 Docker 的 amd64 或 arm64 系统。需要 sudo、systemd、apt 和外网下载权限。已有 Docker 时需 Compose v2。脚本不会主动停止其他网站或代理。

1. 将 panel.example.com 换成你自己的空闲子域名，添加指向 VPS 公网 IPv4 的 A 记录。若无可用 IPv6，勿添加 AAAA。使用 Cloudflare DNS 时先设为仅 DNS。
2. 在云防火墙和主机防火墙放行 TCP 80、443，保留原有 SSH 管理入口。Docker 可能绕过部分主机防火墙规则，优先检查云端访问规则。无需开放 8080。
3. 若 VPS 已用 443 跑 Xray、Nginx 或其他服务，请另选主机。不要为了安装停止现有服务。首次安装会在检测到端口占用时退出。

## 2. 上传私有项目

最简单的方式是在自己电脑上下载私有仓库 ZIP 或使用随附的 SubLite.zip，解压后在包含 install.sh 的目录打开终端。只上传必要文件。以下命令在 Mac 运行，将 ubuntu 和 VPS_IP 替换为你的用户名和地址。自定义 SSH 端口请为 ssh 加 -p，为 scp 加 -P。

```bash
ssh ubuntu@VPS_IP 'mkdir -p ~/SubLite'
scp install.sh Caddyfile compose.yaml server.mjs SubLite.html ubuntu@VPS_IP:SubLite/
ssh ubuntu@VPS_IP
```

若 VPS 已有仓库只读权限，也可以用 Git SSH 克隆私有仓库。无需把令牌放进安装命令。

## 3. 一键安装

在 VPS 上执行下面这一行。省略域名时会提示输入。

```bash
cd ~/SubLite && sudo bash install.sh panel.example.com
```

脚本会在缺少 Docker 时配置 Docker 官方 apt 源，安装引擎和 Compose，创建运行目录，生成 48 位随机十六进制密码，拉取 Node 24 和 Caddy 2 镜像并启动服务。不会修改 DNS、系统防火墙或其他容器。原有系统软件源冲突时请先查阅 [Docker Ubuntu 说明](https://docs.docker.com/engine/install/ubuntu/) 或 [Debian 说明](https://docs.docker.com/engine/install/debian/)。

**首次输出的密码只显示一次。立即存入密码管理器，不要把终端截图上传到仓库。** .env 只保存机器生成的高熵密码摘要及域名。不要改成短口令。Caddy 自动签发和续期 HTTPS 证书。签发完成后访问 https://panel.example.com/ 。

## 4. 验证和维护

用隐私窗口确认先出现登录页，登录后查看首页「登录与操作记录」。退出登录后重新打开首页应要求登录。会话有效期 8 小时，服务重启会清除会话。来自同一 IP 的连续失败尝试达到 8 次后会临时限流。SQLite 记录允许和拒绝结果及时间，不保存密码。数据库目录 data 归容器 UID 1000 所有，保留 30 天。浏览器内的操作记录不会写入 SQLite。

以下命令从项目根目录执行。

```bash
# 状态、证书和启动问题
sudo docker compose -f compose.yaml --env-file .env ps
sudo docker compose -f compose.yaml --env-file .env logs --tail 60 web panel
# 更新代码后重新运行，保留登录密码和审计数据
sudo bash install.sh
# 忘记密码时重置并重启，旧会话失效
sudo bash install.sh panel.example.com --reset-password
# 停止并移除容器，保留证书卷和数据
sudo docker compose -f compose.yaml --env-file .env down
```

备份时先停服务，将 data 和 .env 单独安全保存。更新失败可重新上传旧版本文件后再运行安装脚本。请勿把整个部署目录推送到 GitHub。
