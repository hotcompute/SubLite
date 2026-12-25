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
async function signature(env, id) {
  const key = await crypto.subtle.importKey(
    "raw",
    bytes(env.DATA_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hex(
    await crypto.subtle.sign("HMAC", key, bytes("subscription-v1:" + id)),
  );
}
export async function readSubscription(req, env) {
  try {
    const u = new URL(req.url);
    const m = u.pathname.match(/^\/s\/([a-f0-9-]{36})\.([a-f0-9]{64})$/i);
    if (
      req.method !== "GET" ||
      !m ||
      !env.DATA_KEY ||
      u.protocol !== "https:" ||
      u.hostname !== env.SUB_HOST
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
    const expected = await signature(env, m[1]);
    let diff = 0;
    for (let i = 0; i < 64; i++)
      diff |= m[2].charCodeAt(i) ^ expected.charCodeAt(i);
    if (diff) return fail(404);
    const requested = u.searchParams.get("fmt");
    if (requested && !supported.includes(requested)) return fail(404);
    const { state } = await load(env);
    const sub = state?.subs.find((s) => s.enabled && s.id === m[1]);
    if (!sub) return fail(404);
    const { body, skipped } = format(state, sub, requested || sub.fmt);
    return new Response(body, {
      headers: {
        ...common,
        "Content-Type": "text/plain; charset=utf-8",
        "X-SubLite-Skipped": String(skipped),
      },
    });
  } catch {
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
      return reply(await load(env));
    if (
      req.method !== "POST" ||
      req.headers.get("origin") !== u.origin ||
      req.headers.get("content-type") !== "application/json"
    )
      return fail(403);
    const input = JSON.parse(await limited(req, 1350000));
    if (u.pathname === "/api/state") {
      const { state, revision } = input;
      check(
        Array.isArray(state.catalog) &&
          state.catalog.length <= 200 &&
          state.catalog.every(
            (x) =>
              typeof x.content === "string" &&
              typeof x.id === "string" &&
              typeof x.kind === "string",
          ),
      );
      return reply({ revision: await save(env, state, revision, "save") });
    }
    if (u.pathname === "/api/import")
      return reply(parseFeed(input.text, "手动导入"));
    const { revision, state } = await load(env);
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
      const { body, exported, skipped, warnings, ignored } = format(
        state,
        sub,
        input.fmt,
      );
      const sig = await signature(env, sub.id);
      const link = env.SUB_HOST
        ? "https://" +
          env.SUB_HOST +
          "/s/" +
          sub.id +
          "." +
          sig +
          (input.fmt === sub.fmt ? "" : "?fmt=" + encodeURIComponent(input.fmt))
        : null;
      return reply({ body, exported, skipped, warnings, ignored, link });
    }
    return fail(404);
  } catch (e) {
    if (e.warnings)
      return Response.json(
        { error: "empty", warnings: e.warnings },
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
