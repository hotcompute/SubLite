import { smartServiceDomains, subscriptionTemplate } from "./presets.mjs";

export const stablePolicy = "stable-v1";

export const policyModes = Object.freeze({
  "Mihomo / Clash": ["manual", "latency", "priority"],
  Stash: ["manual", "latency", "priority"],
  "sing-box": ["manual", "latency"],
  Surge: ["manual", "latency", "priority"],
  Shadowrocket: ["manual", "latency"],
  "Quantumult X": ["manual", "latency", "priority"],
  Loon: ["manual", "latency", "priority"],
  Xray: ["fixed", "latency"],
});

// The same IDs address published rule data and saved overrides.
export const policyServices = [
  { id: "ai", label: "人工智能", entries: ["openai", "anthropic", "perplexity"],
    seed: ["openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "perplexity.ai"], target: "代理" },
  { id: "netflix", label: "Netflix", entries: ["netflix"],
    seed: ["netflix.com", "nflxvideo.net", "nflximg.net"], target: "代理" },
  { id: "media", label: "海外媒体", entries: ["youtube", "disney", "spotify"],
    seed: ["youtube.com", "googlevideo.com", "disneyplus.com", "spotify.com"], target: "代理" },
  { id: "social", label: "海外通讯", entries: ["telegram", "discord"],
    seed: ["telegram.org", "t.me", "discord.com"], target: "代理" },
  { id: "developer", label: "开发与谷歌服务", entries: ["github", "google"],
    seed: ["github.com", "githubusercontent.com", "google.com", "gstatic.com"], target: "代理" },
  { id: "china", label: "国内服务", entries: ["cn"],
    seed: ["cn", "baidu.com", "qq.com", "taobao.com", "bilibili.com", "jd.com"], target: "直连" },
];

// Reuse the local catalog so a fresh profile can start with an empty cache.
const offlineGroups = {
  ai: ["ChatGPT", "Claude", "Gemini", "Copilot", "AI"],
  netflix: ["Netflix"],
  media: ["YouTube", "Disney", "Spotify", "PrimeVideo", "Max", "TikTok", "Twitch"],
  social: ["Telegram", "Social"],
  developer: ["Developer", "Google"],
  china: ["China", "ChinaMedia"],
};
export const defaultPolicyDomains = new Map(policyServices.map(({ id, seed }) => [id, [
  ...new Set([...seed, ...offlineGroups[id].flatMap(group => smartServiceDomains.get(group))]),
]]));

// Keep these supplemental domains small enough to ship with every profile.
export const detailedPolicyParents = {
  ai: { tag: "AI 服务", domains: ["sora.com", "chatgpt.livekit.cloud", "host.livekit.cloud", "turn.livekit.cloud",
    "openrouter.ai", "cohere.com", "cohere.ai"] },
  netflix: { tag: "Netflix", domains: ["fast.com", "nflxsearch.net"] },
  media: { tag: "流媒体", domains: ["tv.apple.com", "crunchyroll.com", "paramountplus.com", "peacocktv.com",
    "dazn.com", "dazn-api.com", "dazndn.com"] },
};
export const detailedPolicyDomains = new Map(Object.entries(detailedPolicyParents).map(([id, { domains }]) =>
  [id, [...new Set([...defaultPolicyDomains.get(id), ...domains])]]));

const subservices = {
  ai: [
    ["chatgpt", "ChatGPT", "ChatGPT", ["sora.com", "chatgpt.livekit.cloud", "host.livekit.cloud", "turn.livekit.cloud"]],
    ["claude", "Claude", "Claude"],
    ["gemini", "Gemini", "Gemini"],
    ["copilot", "Copilot", "Copilot"],
    ["other", "其他 AI", "AI", ["openrouter.ai", "cohere.com", "cohere.ai"]],
  ],
  media: [
    ["youtube", "YouTube", "YouTube"],
    ["disney", "Disney+ / Hulu", "Disney"],
    ["prime", "Prime Video", "PrimeVideo"],
    ["max", "Max", "Max"],
    ["apple-tv", "Apple TV+", null, ["tv.apple.com", "play-edge.itunes.apple.com"]],
    ["spotify", "Spotify", "Spotify"],
    ["tiktok", "TikTok", "TikTok"],
    ["twitch", "Twitch", "Twitch"],
    ["other", "其他流媒体", null, ["crunchyroll.com", "paramountplus.com", "peacocktv.com", "dazn.com", "dazn-api.com", "dazndn.com"]],
  ],
};
const detailedServices = new Map(Object.entries(subservices).map(([parent, entries]) => [parent,
  entries.map(([id, label, catalog, extra = []]) => ({
    id: parent + "-" + id, label, domains: [...new Set([...(smartServiceDomains.get(catalog) ?? []), ...extra])],
  })),
]));

export function childPolicyServices(fmt, parent) {
  return fmt === "sing-box" || fmt === "Mihomo / Clash" ? detailedServices.get(parent) ?? [] : [];
}

export function policyServicesFor(fmt) {
  return policyServices.flatMap(service => [service, ...childPolicyServices(fmt, service.id)]);
}

export function clientPolicy(sub, fmt) {
  const configured = sub.policyByFormat?.[fmt];
  return {
    preset: configured?.preset ?? (sub.policyPlugin === stablePolicy &&
      subscriptionTemplate(sub, fmt) === "智能分流" ? stablePolicy : "legacy"),
    mode: configured?.mode ?? (sub.autoTest === false ? fmt === "Xray" ? "fixed" : "manual" : "latency"),
    final: configured?.final ?? "代理",
    targets: configured?.targets ?? {},
  };
}

export function validPolicyOverrides(overrides) {
  if (!overrides || typeof overrides !== "object" || Array.isArray(overrides)) return false;
  return Object.entries(overrides).every(([fmt, policy]) =>
    Object.hasOwn(policyModes, fmt) && policy && typeof policy === "object" &&
    !Array.isArray(policy) &&
    Object.keys(policy).every(key => ["preset", "mode", "final", "targets"].includes(key)) &&
    ["legacy", stablePolicy, "custom", "empty"].includes(policy.preset) &&
    policyModes[fmt].includes(policy.mode) &&
    ["代理", "直连", "拒绝"].includes(policy.final) &&
    policy.targets && typeof policy.targets === "object" && !Array.isArray(policy.targets) &&
    Object.entries(policy.targets).every(([key, target]) =>
      policyServicesFor(fmt).some(service => service.id === key) &&
      typeof target === "string" &&
      /^(?:代理|直连|拒绝|n:[^\x00-\x1f\x7f]{1,80}|region:(?:香港|日本|新加坡|台湾|美国|韩国|英国|德国|加拿大|澳大利亚))$/.test(target),
    ),
  );
}
