const publicHostname = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const nonPublicSuffix = /(?:^|\.)(?:localhost|internal|local|lan|home|invalid|test|onion|arpa|nip\.io|sslip\.io)$/;
const validHostname = host => typeof host === "string" && host.length <= 253 &&
  publicHostname.test(host) && !nonPublicSuffix.test(host);

export function backupSubscriptionHost(env) {
  const host = env.SUB_BACKUP_HOST;
  return validHostname(host) && host !== env.SUB_HOST && host !== env.PANEL_HOST ? host : "";
}

export function isSubscriptionHost(host, env) {
  return host === env.SUB_HOST || (Boolean(host) && host === backupSubscriptionHost(env));
}

export const mirrorChoices = {
  public: "公开镜像",
  domestic: "国内镜像",
  international: "海外镜像",
  custom: "自定义镜像",
};
const publicMirror = "https://cdn.jsdelivr.net/gh/hotcompute/SubLite@policy-rules/v1/";
export const parserFields = { "Quantumult X": "resource_parser_url", Loon: "resource-parser" };
const endpointKeys = ["domestic", "international", "custom", ...Object.values(parserFields)];

// Export addresses only. The Worker and the panel never request them.
function endpoint(value, directory) {
  if (!value) return "";
  if (typeof value !== "string" || value.length > 512 || !/^https:\/\/[a-z0-9.-]+(?:\/[a-z0-9._/@+-]*)?$/i.test(value))
    throw Error("invalid");
  const url = new URL(value);
  if (!validHostname(url.hostname) || (!directory && url.pathname.endsWith("/"))) throw Error("invalid");
  if (directory && !url.pathname.endsWith("/")) url.pathname += "/";
  return url.href;
}

export function normalizeDistribution(settings = {}) {
  if (!settings || typeof settings !== "object" || Array.isArray(settings) ||
      Object.keys(settings).some(key => !endpointKeys.includes(key) || typeof settings[key] !== "string"))
    throw Error("invalid");
  return Object.fromEntries(Object.entries(settings).filter(([, value]) => value).map(([key, value]) =>
    [key, endpoint(value, Object.hasOwn(mirrorChoices, key))]));
}

export function ruleMirror(settings, choice) {
  if (choice === "public") return publicMirror;
  return Object.hasOwn(mirrorChoices, choice) ? endpoint(settings?.[choice], true) : "";
}

export function resourceParser(settings, fmt) {
  return Object.hasOwn(parserFields, fmt) ? endpoint(settings?.[parserFields[fmt]], false) : "";
}

export function supportsRuleMirror(fmt) {
  return ["Mihomo / Clash", "Stash", "sing-box", "Surge", "Shadowrocket", "Quantumult X", "Loon"].includes(fmt);
}

export function supportsSingBoxFullPin(userAgent = "") {
  // Identify the core version, rather than the graphical client's app version.
  const version = /\bsing[ ._-]?box[ /]v?(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)[.-](\d+))?(?=$|[\s(;+/])/i.exec(userAgent);
  if (!version) return false;
  const [, major, minor, patch, channel, build] = version;
  if (+major !== 1 || +minor !== 15) return +major > 1 || (+major === 1 && +minor > 15);
  return +patch > 0 || channel?.toLowerCase() !== "alpha" || +build >= 7;
}
