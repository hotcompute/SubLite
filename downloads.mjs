const dayOf = (time) => Math.floor(time / 86400000);
const oldestDay = (time) => dayOf(time) - 29;
const clients = [
  [/flclash/i, "FlClash"],
  [/clash[ /-]*verge/i, "Clash Verge"],
  [/clash[ /-]*meta/i, "Clash Meta"],
  [/mihomo/i, "Mihomo"],
  [/clash/i, "Clash"],
  [/sing-box/i, "sing-box"],
  [/xray/i, "Xray"],
  [/stash/i, "Stash"],
  [/surge/i, "Surge"],
  [/loon/i, "Loon"],
  [/quantumult/i, "Quantumult X"],
  [/shadowrocket/i, "Shadowrocket"],
  [/\bedg[aeios]*\//i, "Edge"],
  [/firefox\//i, "Firefox"],
  [/(?:chrome|crios|chromium)\//i, "Chrome"],
  [/safari\//i, "Safari"],
  [/\bcurl\//i, "curl"],
  [/\bwget\//i, "Wget"],
];
const platforms = [
  [/iphone|ipad|\bios\b/i, "iOS"],
  [/android/i, "Android"],
  [/windows/i, "Windows"],
  [/macintosh|mac os|macos|darwin/i, "macOS"],
  [/linux/i, "Linux"],
];

function clientLabel(userAgent) {
  const ua = (userAgent || "").slice(0, 512);
  const client = clients.find(([pattern]) => pattern.test(ua))?.[1] || "未知客户端";
  const platform = platforms.find(([pattern]) => pattern.test(ua))?.[1];
  return platform ? client + " · " + platform : client;
}

export async function recordDownload(db, sub, device, fmt, userAgent) {
  const now = Date.now();
  await db.prepare(
    `INSERT INTO download_activity(subscription, device, fmt, client, day, seen, pulls)
     VALUES (?, ?, ?, ?, ?, ?, 1)
     ON CONFLICT(subscription, device, fmt, client, day) DO UPDATE SET
       seen = max(seen, excluded.seen), pulls = pulls + 1`,
  ).bind(sub.downloadId || sub.id, device, fmt, clientLabel(userAgent), dayOf(now), now).run();
}

export async function listDownloads(db, sub) {
  const { results } = await db.prepare(
    `SELECT device, fmt, client, max(seen) AS seen, sum(pulls) AS pulls
     FROM download_activity WHERE subscription=? AND day>=?
     GROUP BY device, fmt, client ORDER BY seen DESC, device, fmt, client LIMIT 100`,
  ).bind(sub.downloadId || sub.id, oldestDay(Date.now())).all();
  return results;
}

export function pruneDownloads(db, time) {
  return db.prepare("DELETE FROM download_activity WHERE day < ?").bind(oldestDay(time)).run();
}
