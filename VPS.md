# 在 VPS 上运行本地处理面板

[返回项目](https://github.com/hotcompute/SubLite) · [云端持久化和订阅链接](https://github.com/hotcompute/SubLite/blob/main/Cloudflare.md)

此模式提供 HTTPS、管理员登录、登录记录和浏览器内的节点处理。刷新页面会清空工作区。需要自动拉取和长期可用的订阅地址时请选择 Cloudflare。

## 安装

准备独立的 Ubuntu 或 Debian 主机，把面板域名的 A 记录指向服务器，有 AAAA 时确保 IPv6 可用。放行 TCP 80 和 443，确认没有其他服务占用。

[下载 ZIP](https://github.com/hotcompute/SubLite/archive/refs/heads/main.zip) 后解压，进入项目目录执行最后一行即可。也可通过 Git 安装。

```sh
git clone https://github.com/hotcompute/SubLite.git
cd SubLite
sudo bash install.sh
```

按提示输入域名，保存仅显示一次的随机密码。脚本在缺少 Docker 时安装 Docker Engine 和 Compose，启动面板与 [Caddy 自动 HTTPS](https://caddyserver.com/docs/automatic-https)。已有 Docker 时请先确认 [Compose 插件](https://docs.docker.com/compose/install/linux/) 可用。

## 运维

- 登录后先导入节点，离开前下载备份。不要将 .env、data 目录或备份上传到仓库。
- 查看状态用 `sudo docker compose ps`。证书异常先检查 DNS 和端口，再查看 `sudo docker compose logs --tail 50 web`，不要公开原始日志。
- 重置密码用 `sudo bash install.sh panel.example.com --reset-password`，替换为实际域名。
- 升级前备份 .env 和 data，在原目录更新源码后重新执行安装脚本，保留原密码。停止服务用 `sudo docker compose down`。
