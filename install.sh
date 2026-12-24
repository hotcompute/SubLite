#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo '请使用 sudo bash install.sh'; exit 1; }
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) echo '仅支持 Ubuntu / Debian'; exit 1;; esac
domain=${1:-}
if [[ -s .env ]]; then
  current=$(sed -n 's/^PANEL_HOST=//p' .env)
  [[ -z "$domain" || "$domain" == "$current" ]] || { echo '现有域名不同，请先备份并手动检查 .env'; exit 1; }
  domain=$current
fi
if [[ -z "$domain" ]]; then read -rp '面板域名（如 panel.example.com）：' domain; fi
[[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo '请输入小写公网域名，无协议和路径'; exit 1; }
if [[ ! -s .env ]] && command -v ss >/dev/null && [[ -n "$(ss -H -ltn 'sport = :80 or sport = :443')" ]]; then
 echo '80 或 443 已被占用，未停止现有服务。请使用独立主机。'; exit 1
fi
if ! command -v docker >/dev/null; then
  apt-get update
  apt-get install -y ca-certificates curl openssl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/sublite-docker.asc
  chmod 644 /etc/apt/keyrings/sublite-docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/sublite-docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" >/etc/apt/sources.list.d/sublite-docker.list
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  systemctl enable --now docker
fi
docker compose version >/dev/null || { echo '现有 Docker 缺少 Compose v2，请安装 docker-compose-plugin'; exit 1; }
docker info >/dev/null
command -v openssl >/dev/null || apt-get install -y openssl
install -d -o 1000 -g 1000 -m 700 data
chmod 644 server.mjs SubLite.html Caddyfile
if [[ ! -s .env || ${2:-} == --reset-password ]]; then
  password=$(openssl rand -hex 24)
  hash=$(printf %s "$password" | sha256sum | cut -d' ' -f1)
  tmp=$(mktemp .env.XXXXXX)
  printf 'PANEL_HOST=%s\nADMIN_HASH=%s\n' "$domain" "$hash" >"$tmp"
  mv "$tmp" .env
  printf '新管理员密码（仅显示一次，请立即保存）：%s\n' "$password"
  unset password
fi
docker compose config -q
docker compose up -d --force-recreate
docker compose ps
printf '容器已启动。证书签发后访问 https://%s/ ，请验证登录。\n' "$domain"
