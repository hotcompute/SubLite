const dayOf = (time) => Math.floor(time / 86400000);
const oldestDay = (time) => dayOf(time) - 29;
const clients = [
  [/\bstash\b/i, "Stash", "Stash"],
  [/\bshadowrocket\b/i, "Shadowrocket"],
  [/\bsurge\b/i, "Surge", "Surge"],
  [/\bloon\b/i, "Loon", "Loon"],
  [/\bquantumult(?:%20|[ ._-])*x\b/i, "Quantumult X", "Quantumult X"],
  [/\bflclash\b/i, "FlClash", "Mihomo / Clash"],
  [/\bclash[ ._/-]*verge(?:[ ._-]*rev)?\b/i, "Clash Verge", "Mihomo / Clash"],
  [/\bclash[ ._/-]*meta\b/i, "Clash Meta", "Mihomo / Clash"],
  [/\bmihomo\b/i, "Mihomo", "Mihomo / Clash"],
  [/\bclash/i, "Clash", "Mihomo / Clash"],
  [/\b(?:sing[ ._-]?box\b|sf[aimt]\/)/i, "sing-box", "sing-box"],
  [/\bv2rayng\b/i, "v2rayNG"],
  [/\bv2rayn\b/i, "v2rayN"],
  [/\bxray\b/i, "Xray"],
  [/\bquantumult\b/i, "Quantumult"],
  [/\bedg[aeios]*\//i, "Edge"],
  [/firefox\//i, "Firefox"],
  [/(?:chrome|crios|chromium)\//i, "Chrome"],
  [/safari\//i, "Safari"],
  [/\bcurl\//i, "curl"],
  [/\bwget\//i, "Wget"],
];
const platforms = [
  [/\bappletv|\btvos\b/i, "tvOS"],
  [/\bipad/i, "iPadOS"],
  [/iphone|ipod|\bios\b/i, "iOS"],
  [/android/i, "Android"],
  [/windows/i, "Windows"],
  [/\b(?:macintosh|macos|mac)\b/i, "macOS"],
  [/linux/i, "Linux"],
];

export function identifyClient(userAgent) {
  const ua = (userAgent || "").slice(0, 512);
  const [, name = "未知客户端", format = "Base64"] =
    clients.find(([pattern]) => pattern.test(ua)) || [];
  const platform = platforms.find(([pattern]) => pattern.test(ua))?.[1];
  return { label: platform ? name + " · " + platform : name, format };
}

export async function recordDownload(db, sub, device, fmt, client) {
  const now = Date.now();
  await db.prepare(
    `INSERT INTO download_activity(subscription, device, fmt, client, day, seen, pulls)
     VALUES (?, ?, ?, ?, ?, ?, 1)
     ON CONFLICT(subscription, device, fmt, client, day) DO UPDATE SET
       seen = max(seen, excluded.seen), pulls = pulls + 1`,
  ).bind(sub.downloadId || sub.id, device, fmt, client, dayOf(now), now).run();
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
