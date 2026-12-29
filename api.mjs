import { importMessage } from "./state.mjs";
import {
  load,
  save,
  limited,
  parseFeed,
  pull,
  due,
  nextUpdate,
  check,
  hex,
  bytes,
} from "./state.mjs";
import { format, supported } from "./formats.mjs";
import { autoSubscriptionFormat } from "./presets.mjs";
import { identifyClient, listDownloads, recordDownload } from "./downloads.mjs";
import { backupSubscriptionHost, isSubscriptionHost, supportsSingBoxFullPin } from "./distribution.mjs";
export const common = {
  "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
};
const fail = (status, reason = "unavailable") =>
  Response.json({ error: reason }, { status, headers: common });
const reply = (x) => Response.json(x, { headers: common });
const deviceId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
async function signature(env, id, device = "") {
  const key = await crypto.subtle.importKey(
    "raw",
    bytes(env.DATA_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const message = device ? "subscription-device-v1:" + id + ":" + device : "subscription-v1:" + id;
  return hex(await crypto.subtle.sign("HMAC", key, bytes(message)));
}

async function subscriptionLink(env, state, target) {
  const sub = state?.subs.find((s) => s.enabled && s.id === target?.id);
  const device = target?.device ?? "";
  check(sub && (device === "" || (deviceId.test(device) && sub.devices?.some((d) => d.id === device))), "format");
  if (!env.SUB_HOST) return null;
  const entry = target?.entry ?? "primary";
  check(entry === "primary" || (entry === "backup" && backupSubscriptionHost(env)), "format");
  const host = entry === "backup" ? backupSubscriptionHost(env) : env.SUB_HOST;
  const link = new URL("https://" + host + "/s/" + sub.id + "." + await signature(env, sub.id, device));
  if (device) link.searchParams.set("device", device);
  return link.href;
}

export async function readSubscription(req, env, ctx) {
  try {
    const u = new URL(req.url);
    const m = u.pathname.match(/^\/s\/([a-f0-9-]{36})\.([a-f0-9]{64})$/i);
    if (
      req.method !== "GET" ||
      !m ||
      !env.DATA_KEY ||
      u.protocol !== "https:" ||
      !isSubscriptionHost(u.hostname, env)
    )
      return fail(404);
    if (
      env.SUB_LIMIT &&
      !(
        await env.SUB_LIMIT.limit({
          key: req.headers.get("cf-connecting-ip") || "unknown",
        })
      ).success
    )
      return fail(429);
    const device = u.searchParams.get("device") || "";
    if (device && !deviceId.test(device)) return fail(404);
    const expected = await signature(env, m[1], device);
    let diff = 0;
    for (let i = 0; i < 64; i++)
      diff |= m[2].charCodeAt(i) ^ expected.charCodeAt(i);
    if (diff) return fail(404);
    const requested = u.searchParams.get("fmt");
    const auto = requested === autoSubscriptionFormat;
    if (requested && !auto && !supported.includes(requested)) return fail(404);
    const { state } = await load(env);
    const sub = state?.subs.find((s) => s.enabled && s.id === m[1]);
    if (!sub || (device && !sub.devices?.some((d) => d.id === device))) return fail(404);
    const userAgent = req.headers.get("user-agent") || "";
    const client = identifyClient(userAgent);
    const fmt = auto ? client.format : requested || sub.fmt;
    const { body, skipped } = format(state, sub, fmt, {
      mirror: u.searchParams.get("mirror"),
      useParser: u.searchParams.get("parser") === "1",
      fullPin: u.searchParams.get("sb-pin") === "1" || supportsSingBoxFullPin(userAgent),
    });
    const recorded = recordDownload(env.DB, sub, device, fmt, client.label)
      .catch(() => console.warn("SubLite download activity write failed"));
    if (ctx) ctx.waitUntil(recorded);
    else await recorded;
    return new Response(body, {
      headers: {
        ...common,
        ...((auto || fmt === "sing-box") && { Vary: "User-Agent" }),
        "Content-Type": "text/plain; charset=utf-8",
        "X-SubLite-Skipped": String(skipped),
      },
    });
  } catch (error) {
    if (error.message === "sing-box-pin-required") return fail(422, "sing-box-pin-required");
    return fail(404);
  }
}
export async function api(req, env) {
  const u = new URL(req.url);
  if (
    req.headers.get("x-sublite-ui") !== "1" ||
    req.headers.get("sec-fetch-site") !== "same-origin"
  )
    return fail(403);
  try {
    if (req.method === "GET" && u.pathname === "/api/state")
      return reply({ ...await load(env), backupHost: backupSubscriptionHost(env) });
    if (
      req.method !== "POST" ||
      req.headers.get("origin") !== u.origin ||
      req.headers.get("content-type") !== "application/json"
    )
      return fail(403);
    const input = JSON.parse(await limited(req, 1350000));
    if (u.pathname === "/api/state") {
      const { state, revision, linkFor } = input;
      check(
        Array.isArray(state.catalog) &&
          state.catalog.length <= 300 &&
          state.catalog.every(
            (x) =>
              typeof x.content === "string" &&
              typeof x.id === "string" &&
              typeof x.kind === "string",
          ),
      );
      const link = linkFor === undefined ? undefined : await subscriptionLink(env, state, linkFor);
      return reply({ revision: await save(env, state, revision, "save"), link });
    }
    if (u.pathname === "/api/import")
      return reply(parseFeed(input.text, "手动导入"));
    const { revision, state } = await load(env);
    if (u.pathname === "/api/link")
      return reply({ link: await subscriptionLink(env, state, input) });
    if (u.pathname === "/api/downloads") {
      const sub = state?.subs.find((s) => s.id === input.id);
      if (!sub) return fail(404);
      return reply(await listDownloads(env.DB, sub));
    }
    if (u.pathname === "/api/browser-claim") {
      if (revision !== input.revision) return reply({ state, revision });
      const a = state?.sources[input.index];
      check(Number.isSafeInteger(input.index) && a?.mode === "browser");
      const now = Date.now();
      if (nextUpdate(state, a, now) > now) return reply({ claimed: false });
      // A closing tab must not consume a whole update interval.
      a.claimUntil = now + 90000;
      try {
        const rev = await save(env, state, revision, "refresh");
        return reply({ claimed: true, claimUntil: a.claimUntil, revision: rev });
      } catch (error) {
        if (error.message !== "conflict") throw error;
        return reply(await load(env));
      }
    }
    if (u.pathname === "/api/refresh") {
      check(revision === input.revision && state, "conflict");
      const selected = state.sources.filter(
        (a) => a.enabled && a.mode !== "browser" && a.mode !== "manual" && (!input.name || input.name === a.name),
      );
      check(selected.length, "empty");
      let failed = 0;
      for (const a of selected) {
        try {
          await pull(state, a, env);
        } catch (error) {
          a.failure = importMessage(error);
          a.failed = true;
          a.lastTry = Date.now();
          failed++;
        }
      }
      return reply({
        revision: await save(env, state, revision, "refresh"),
        state,
        failed,
      });
    }
    if (u.pathname === "/api/export") {
      const sub = state?.subs.find((x) => x.id === input.id && x.enabled);
      check(sub && supported.includes(input.fmt), "format");
      const fullPin = input.fmt === "sing-box" && input.fullPin === true;
      const { body, exported, skipped, warnings, ignored } = format(state, sub, input.fmt, { fullPin });
      const base = await subscriptionLink(env, state, { id: sub.id });
      const link = base ? new URL(base) : null;
      if (link && input.fmt !== sub.fmt) link.searchParams.set("fmt", input.fmt);
      if (link && fullPin) link.searchParams.set("sb-pin", "1");
      return reply({ body, exported, skipped, warnings, ignored, link: link?.href ?? base });
    }
    return fail(404);
  } catch (e) {
    if (e.warnings)
      return Response.json(
        { error: e.message, warnings: e.warnings },
        { status: 422, headers: common },
      );
    const codes = {
      conflict: 409,
      size: 413,
      empty: 422,
      target: 422,
      format: 422,
      invalid: 400,
    };
    return Object.hasOwn(codes, e.message)
      ? fail(codes[e.message], e.message)
      : fail(400, "invalid");
  }
}
export async function scheduledUpdate(env, now) {
  const { state, revision } = await load(env);
  if (!state) return;
  let dirty = false;
  for (const a of state.sources
    .filter((a) => due(state, a, now))
    .sort((a, b) => (a.lastTry || 0) - (b.lastTry || 0))
    .slice(0, 8)) {
    dirty = true;
    try {
      await pull(state, a, env);
    } catch (error) {
      a.failure = importMessage(error);
      a.failed = true;
      a.lastTry = now;
    }
  }
  if (dirty) await save(env, state, revision, "scheduled");
}
