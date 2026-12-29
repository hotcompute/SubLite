import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { join, resolve } from "node:path";
import { policyServices } from "../policy.mjs";

const [checkout, destination, cidrCheckout, cidrLicense] = process.argv.slice(2);
if (!checkout || !destination || Boolean(cidrCheckout) !== Boolean(cidrLicense))
  throw new Error("Usage: node scripts/build-policy-rules.mjs <v2fly checkout> <output dir> [<Loyalsoldier release checkout> <license file>]");
const sha = execFileSync("git", ["-C", checkout, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
const cidrSha = cidrCheckout
  ? execFileSync("git", ["-C", cidrCheckout, "rev-parse", "HEAD"], { encoding: "utf8" }).trim()
  : undefined;
const directory = resolve(destination, "v1");
mkdirSync(directory, { recursive: true });

// v2fly inclusion predicates filter the included entries; their attributes are
// not copied onto the parent. Convert only exact and suffix matches to keep
// the meaning identical across the published client dialects.
const parsed = new Map();
const hostPattern = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i;
function readList(name) {
  if (!/^[a-z0-9][a-z0-9_!.-]*$/i.test(name)) throw new Error("Invalid upstream list: " + name);
  if (!parsed.has(name)) {
    const entries = readFileSync(join(checkout, "data", name), "utf8").split(/\r?\n/)
      .map((line) => line.split("#", 1)[0].trim()).filter(Boolean)
      .map(line => {
        const [entry, ...attributes] = line.split(/\s+/);
        const colon = entry.indexOf(":");
        return {
          kind: colon < 0 ? "domain" : entry.slice(0, colon),
          value: colon < 0 ? entry : entry.slice(colon + 1),
          attributes: attributes.filter(attribute => attribute.startsWith("@")).map(attribute => attribute.slice(1)),
        };
      });
    parsed.set(name, entries);
  }
  return parsed.get(name);
}

function* expand(name, predicates = [], path = []) {
  if (path.includes(name)) throw new Error("Upstream include loop: " + [...path, name].join(" → "));
  for (const entry of readList(name)) {
    if (entry.kind === "include") {
      // A domain must satisfy both the nested and the outer include predicates.
      yield* expand(entry.value, [...predicates, ...entry.attributes], [...path, name]);
    } else if (predicates.every(predicate => predicate.startsWith("-")
      ? !entry.attributes.includes(predicate.slice(1)) : entry.attributes.includes(predicate))) {
      yield entry;
    }
  }
}

const output = {};
function emit(name, data) {
  writeFileSync(join(directory, name), data);
  output[name] = createHash("sha256").update(data).digest("hex");
}

function readChinaCIDRs(path) {
  const lines = readFileSync(path, "utf8").trim().split(/\r?\n/);
  if (lines.shift()?.trim() !== "payload:") throw new Error("Unexpected Loyalsoldier CIDR payload");
  const rows = lines.map(line => {
    const value = line.trim().match(/^-\s*['"]?([0-9a-f:.]+\/[0-9]{1,3})['"]?$/i)?.[1];
    if (!value) throw new Error("Invalid line in Loyalsoldier CIDR payload");
    const [address, bits] = value.split("/");
    const family = isIP(address);
    if (!family || Number(bits) > (family === 4 ? 32 : 128)) throw new Error("Invalid upstream IP prefix");
    return value;
  });
  if (!rows.length) throw new Error("Empty Loyalsoldier CIDR payload");
  return [...new Set(rows)].sort();
}

const chinaCIDRs = cidrCheckout ? readChinaCIDRs(join(cidrCheckout, "cncidr.txt")) : [];
const coverage = {};
for (const service of policyServices) {
  const exact = new Set();
  const suffix = new Set();
  let skipped = 0;
  for (const source of service.entries) {
    for (const { kind, value, attributes } of expand(source)) {
      const host = value.toLowerCase();
      if (attributes.includes("ads") ||
        (service.id === "china" ? attributes.includes("!cn") : attributes.includes("cn"))) continue;
      if ((kind !== "domain" && kind !== "full") || host.length > 253 || !hostPattern.test(host)) {
        skipped++;
        continue;
      }
      (kind === "full" ? exact : suffix).add(host);
    }
  }
  if (exact.size + suffix.size < 5) throw new Error("Upstream rules missing for " + service.id);
  const domain = [...exact].sort();
  const domain_suffix = [...suffix].sort();
  const ip_cidr = service.id === "china" ? chinaCIDRs : [];
  const classic = [...domain.map(host => "DOMAIN," + host),
    ...domain_suffix.map(host => "DOMAIN-SUFFIX," + host),
    ...ip_cidr.map(cidr => (cidr.includes(":") ? "IP-CIDR6," : "IP-CIDR,") + cidr)];
  const quantumult = [...domain.map(host => "host," + host + ",direct"),
    ...domain_suffix.map(host => "host-suffix," + host + ",direct"),
    ...ip_cidr.map(cidr => (cidr.includes(":") ? "ip6-cidr," : "ip-cidr,") + cidr + ",direct")];
  emit(service.id + ".yaml", "payload:\n" + classic.map(rule => "  - " + rule).join("\n") + "\n");
  emit(service.id + ".json", JSON.stringify({
    version: 1, rules: [{ ...(domain.length && { domain }), ...(domain_suffix.length && { domain_suffix }) },
      ...(ip_cidr.length ? [{ ip_cidr }] : [])],
  }) + "\n");
  emit(service.id + ".list", classic.join("\n") + "\n");
  emit(service.id + ".qx.list", quantumult.join("\n") + "\n");
  coverage[service.id] = { exact: exact.size, suffix: suffix.size, ipCIDRs: ip_cidr.length, unsupported: skipped };
}
emit("LICENSE-v2fly.txt", readFileSync(join(checkout, "LICENSE"), "utf8"));
if (cidrLicense) emit("LICENSE-Loyalsoldier.txt", readFileSync(cidrLicense, "utf8"));
writeFileSync(join(directory, "manifest.json"), JSON.stringify({
  version: 1,
  sources: [
    { repository: "https://github.com/v2fly/domain-list-community", commit: sha, license: "LICENSE-v2fly.txt" },
    ...(cidrSha ? [{ repository: "https://github.com/Loyalsoldier/clash-rules/tree/release",
      commit: cidrSha, license: "LICENSE-Loyalsoldier.txt", files: ["china.yaml", "china.json", "china.list", "china.qx.list"] }] : []),
  ],
  coverage, sha256: output,
}, null, 2) + "\n");
console.log(JSON.stringify({ sourceCommit: sha, cidrCommit: cidrSha, coverage }));
