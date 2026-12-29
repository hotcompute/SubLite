import { load, sourceURL } from "./state.mjs";
import { isSubscriptionHost } from "./distribution.mjs";

// Runs in a dedicated same-origin worker. Keep the panel's connect-src narrow.
async function readFeed(event) {
  try {
    const response = await fetch(event.data, {
      mode: "cors", credentials: "omit", redirect: "error",
      cache: "no-store", referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) return postMessage({ error: "HTTP " + response.status });
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let size = 0, text = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 1000000) {
        await reader.cancel();
        return postMessage({ error: "内容超过 1 MB" });
      }
      text += decoder.decode(value, { stream: true });
    }
    postMessage({ text: text + decoder.decode() });
  } catch {
    postMessage({ error: "浏览器无法读取，请检查网络、跨域权限或登录验证" });
  }
}

export async function browserReader(env, url, request) {
  const deny = () => new Response(null, { status: 403 });
  if (request.headers.get("Sec-Fetch-Dest") !== "worker" ||
      request.headers.get("Sec-Fetch-Site") !== "same-origin") return deny();
  const { state, revision } = await load(env);
  const a = state?.sources[Number(url.searchParams.get("index"))];
  if (!a?.enabled || a.mode !== "browser" ||
      String(revision) !== url.searchParams.get("rev")) return deny();
  const target = sourceURL(a.url, true);
  if (target.hostname === env.PANEL_HOST || isSubscriptionHost(target.hostname, env)) return deny();
  return new Response("self.onmessage = " + readFeed.toString(), {
    headers: {
      "Content-Type": "text/javascript; charset=utf-8",
      "Cache-Control": "private, no-store",
      "Cross-Origin-Resource-Policy": "same-origin",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; connect-src " + target.origin,
    },
  });
}
