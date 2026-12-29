import { parseNode, nodeKey } from "./links.mjs";
import { parse as yaml } from "yaml";
import { supported } from "./presets.mjs";
import { stablePolicy, validPolicyOverrides } from "./policy.mjs";
import { isSubscriptionHost, normalizeDistribution } from "./distribution.mjs";
import { normalizeNodeDNS } from "./dns.mjs";
const enc = new TextEncoder(),
  dec = new TextDecoder("utf-8", { fatal: true });
export const bytes = (s) => enc.encode(s);
export function b64(buf) {
  if (buf.toBase64) return buf.toBase64();
  let out = "";
  for (let i = 0; i < buf.length; i += 8192)
    out += String.fromCharCode(...buf.subarray(i, i + 8192));
  return btoa(out);
}
export function hex(data) {
  return Array.from(new Uint8Array(data), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}
const raw = (s) =>
  Uint8Array.fromBase64
    ? Uint8Array.fromBase64(s.replace(/-/g, "+").replace(/_/g, "/"))
    : Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (x) =>
        x.charCodeAt(0),
      );
export const decode = (s) => dec.decode(raw(s));
export function check(ok, msg = "invalid") {
  if (!ok) throw new Error(msg);
}
async function aes(env) {
  check(/^[0-9a-f]{64}$/.test(env.DATA_KEY));
  return crypto.subtle.importKey(
    "raw",
    Uint8Array.from(env.DATA_KEY.match(/../g), (x) => parseInt(x, 16)),
    "AES-GCM",
    false,
    ["encrypt", "decrypt"],
  );
}
export async function seal(env, state, version) {
  const iv = crypto.getRandomValues(new Uint8Array(12)),
    plain = bytes(JSON.stringify(state));
  check(plain.length <= 1300000, "size");
  const payload = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: bytes("SubLite:" + version) },
    await aes(env),
    plain,
  );
  return b64(iv) + "." + b64(new Uint8Array(payload));
}
export async function open(env, data, version) {
  const [iv, payload] = data.split(".");
  return JSON.parse(
    dec.decode(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: raw(iv),
          additionalData: bytes("SubLite:" + version),
        },
        await aes(env),
        raw(payload),
      ),
    ),
  );
}
export async function load(env) {
  const row = await env.DB.prepare(
    "SELECT revision,sealed FROM workspace WHERE id=1",
  ).first();
  return row
    ? {
        revision: row.revision,
        state: await open(env, row.sealed, row.revision),
      }
    : { revision: 0, state: null };
}
export function validate(s) {
  normalizeDistribution(s.distribution);
  const text = (x, max = 512) =>
    typeof x === "string" && x.length <= max && !/[\x00-\x1f\x7f]/.test(x);
  const uuid = (x) => typeof x === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(x);
  for (const [k, n] of Object.entries({
    sources: 24,
    nodes: 2500,
    subs: 80,
    custom: 200,
    templates: 100,
    rules: 100,
    opts: 9,
  }))
    check(Array.isArray(s[k]) && s[k].length <= n);
  check(
    s.opts.length === 9 &&
      s.templates.length === s.rules.length &&
      s.opts.every((x) => typeof x === "boolean"),
  );
  for (const k of ["order", "pat", "rep", "period", "at"])
    check(text(s[k], 200));
  check(/^([01]\d|2[0-3]):[0-5]\d$/.test(s.at));
  check(Number.isSafeInteger(s.offset) && Math.abs(s.offset) <= 840);
  for (const a of s.sources) {
    check(
      text(a.name) &&
        a.name.trim() &&
        typeof a.enabled === "boolean" &&
        text(a.ua, 255) &&
        text(a.url, 8192) &&
        text(a.cycle),
    );
    check(
      [a.used, a.total].every(
        (n) => n == null || (Number.isFinite(n) && n >= 0),
      ),
    );
    check([undefined, "cloud", "browser", "manual"].includes(a.mode));
    normalizeNodeDNS(a.nodeDNS);
    if (a.mode !== "manual" || a.url) sourceURL(a.url, true);
    if (a.mode === "browser") {
      check(Number.isSafeInteger(a.lastTry ?? 0));
      check(Number.isSafeInteger(a.claimUntil ?? 0));
    }
  }
  for (const n of s.nodes)
    check(
      text(n.name, 1024) &&
        text(n.src) &&
        text(n.type, 64) &&
        text(n.uid, 80) &&
        n.uid &&
        text(n.url, 16000) &&
        validURI(n.url) &&
        [true, false, null].includes(n.ok),
    );
  for (const sub of s.subs) {
    check(
      text(sub.name) &&
        text(sub.fmt) &&
        text(sub.src) &&
        text(sub.rule) &&
        typeof sub.enabled === "boolean" &&
        typeof sub.id === "string" &&
        /^[a-f0-9-]{36}$/i.test(sub.id),
    );
    for (const key of ["filterAds", "strictTLS"])
      if (sub[key] !== undefined) check(typeof sub[key] === "boolean");
    if (sub.autoTest !== undefined) check(typeof sub.autoTest === "boolean");
    if (sub.policyPlugin !== undefined) check(sub.policyPlugin === stablePolicy);
    if (sub.policyByFormat !== undefined) check(validPolicyOverrides(sub.policyByFormat));
    if (sub.downloadId !== undefined)
      check(typeof sub.downloadId === "string" && /^[a-f0-9-]{36}$/i.test(sub.downloadId));
    if (sub.devices !== undefined)
      check(
        Array.isArray(sub.devices) &&
          sub.devices.length <= 20 &&
          sub.devices.every((d) => uuid(d?.id) && text(d.name, 60) && d.name.trim()) &&
          new Set(sub.devices.map((d) => d.id)).size === sub.devices.length,
      );
    if (sub.rulesByFormat !== undefined)
      check(
        sub.rulesByFormat && typeof sub.rulesByFormat === "object" &&
          !Array.isArray(sub.rulesByFormat) &&
          Object.entries(sub.rulesByFormat).every(([fmt, rule]) => supported.includes(fmt) && text(rule)),
      );
    if (sub.ids)
      check(
        Array.isArray(sub.ids) &&
          sub.ids.length <= 2500 &&
          sub.ids.every((id) => text(id, 80)),
      );
    if (sub.external)
      check(
        Array.isArray(sub.external) &&
          sub.external.length <= 300 &&
          sub.external.every(
            (e) =>
              text(e.id) &&
              text(e.policy, 1024) &&
              (!e.target || text(e.target, 1024)),
          ),
      );
  }
  for (const r of s.custom)
    check(
      text(r.id) &&
        text(r.name) &&
        text(r.fmt) &&
        typeof r.content === "string" &&
        r.content.length <= 300000 &&
        text(r.kind) &&
        !r.repo,
    );
  for (const [rows, key] of [
    [s.sources, "name"],
    [s.nodes, "uid"],
    [s.subs, "id"],
    [s.custom, "id"],
  ])
    check(new Set(rows.map((r) => r[key])).size === rows.length);
  check(new Set(s.subs.map((r) => r.downloadId || r.id)).size === s.subs.length);
}
export async function save(env, state, rev, action) {
  validate(state);
  check(Number.isSafeInteger(rev) && rev >= 0);
  const data = await seal(env, state, rev + 1);
  const op = rev
    ? env.DB.prepare(
        "UPDATE workspace SET revision=?, sealed=? WHERE id=1 AND revision=?",
      ).bind(rev + 1, data, rev)
    : env.DB.prepare(
        "INSERT OR IGNORE INTO workspace(id,revision,sealed) VALUES(1,1,?)",
      ).bind(data);
  const [result] = await env.DB.batch([
    op,
    env.DB.prepare(
      "INSERT INTO changes(observed,action) SELECT unixepoch(),? WHERE changes()=1",
    ).bind(action),
  ]);
  check(result.meta.changes === 1, "conflict");
  return rev + 1;
}
export async function limited(r, max) {
  check(r.body && Number(r.headers.get("content-length") || 0) <= max, "size");
  const reader = r.body.getReader(),
    decoder = new TextDecoder(),
    parts = [];
  let len = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if ((len += value.byteLength) > max) {
      await reader.cancel();
      throw Error("size");
    }
    parts.push(decoder.decode(value, { stream: true }));
  }
  return parts.join("") + decoder.decode();
}
export function sourceURL(s, customPort = false) {
  const u = new URL(s);
  check(
    u.protocol === "https:" &&
      !u.username &&
      !u.password &&
      (!u.port || (customPort && +u.port >= 1024 && +u.port <= 65535)) &&
      !u.hash &&
      /^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/.test(u.hostname) &&
      !/(^|\.)(localhost|internal|local|lan|home|invalid|test|onion|arpa|nip\.io|sslip\.io)$/.test(
        u.hostname,
      ),
  );
  return u;
}
const validURI = (s) =>
  /^(vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|socks5?|https?|wireguard|anytls):\/\/[^\s#]+(?:#.*)?$/i.test(
    s,
  );
function importedCertificatePins(p) {
  if (p.tls?.certificate_sha256 == null) return p.fingerprint;
  const pins = [p.tls.certificate_sha256].flat().map(value => {
    check(typeof value === "string" && /^[a-z0-9+/]{43}=$/i.test(value));
    return hex(raw(value));
  });
  check(pins.length && pins.every(pin => pin.length === 64));
  return pins.join(",");
}
function fromProxy(p) {
  p = { ...p };
  if (p.tls === "true") p.tls = true;
  if (["false", "0"].includes(p["skip-cert-verify"]))
    delete p["skip-cert-verify"];
  if (typeof p.server === "string")
    p.server = p.server.replace(/^\[([a-f\d:.]+)\]$/i, "$1");
  if (p.network === "raw") p.network = "tcp";
  if (p.type === "hy2") p.type = "hysteria2";
  if (p.type === "socks") p.type = "socks5";
  if (p.type === "hysteria2" && p.ports && typeof p.ports === "number")
    p.ports = String(p.ports);
  if (p.type === "hysteria2" && p.port && p.ports && /^[0-9]+$/.test(p.port))
    check(+p.port > 0 && +p.port <= 65535);

  const scheme = { shadowsocks: "ss", socks: "socks5" }[p.type] || p.type,
    host = p.server,
    ranges =
      p.ports ||
      p.server_ports?.map((x) => String(x).replace(":", "-")).join(","),
    port = ranges ? p.port || ranges : +(p.port || p.server_port);
  check(
    [
      "ss",
      "vless",
      "trojan",
      "hysteria2",
      "socks5",
      "http",
      "vmess",
      "tuic",
      "anytls",
    ].includes(scheme) &&
      /^[\w.:-]+$/.test(host || "") &&
      (ranges
        ? scheme === "hysteria2" &&
          typeof ranges === "string" &&
          /^[0-9,-]+$/.test(ranges)
        : port > 0 && port <= 65535),
  );
  check(!p.detour && !p["dialer-proxy"]);
  const flags = [p["skip-cert-verify"], p.tls?.insecure]
    .filter((v) => v != null)
    .map((v) => String(v).toLowerCase());
  check(flags.every((v) => ["0", "1", "true", "false"].includes(v)));
  const skip = flags.some((v) => v === "1" || v === "true");
  check(!skip || !flags.some((v) => v === "0" || v === "false"));
  check(
    !p.tls?.certificate_public_key_sha256 &&
      (!p.fingerprint ||
        (scheme === "hysteria2" &&
          typeof p.fingerprint === "string" &&
          /^[a-f0-9]{64}$/i.test(p.fingerprint))) &&
      (!p.encryption || p.encryption === "none") &&
      ((!p.hop_interval && !p["hop-interval"]) ||
        (scheme === "hysteria2" && ranges)) &&
      !p["ws-opts"]?.["max-early-data"] &&
      !p.transport?.max_early_data,
  );
  const name = p.name || p.tag || host,
    net = p.transport?.type || p.network || "tcp";
  check(["tcp", "udp", "ws", "grpc", "xhttp"].includes(net));
  const q = new URLSearchParams(),
    tls = p.tls === true || p.tls?.enabled,
    real =
      p["reality-opts"] ||
      (p.tls?.reality?.enabled === false ? null : p.tls?.reality);
  if (real) check(real["public-key"] || real.public_key);
  if (["hysteria2", "trojan", "anytls"].includes(scheme)) check(p.password);
  if (["vless", "vmess", "tuic"].includes(scheme)) check(p.uuid);
  check(
    !p.tls?.certificate &&
      !p.tls?.certificate_path &&
      !p["ca-str"] &&
      !p.ca &&
      !p.tls?.ech?.enabled &&
      !p.tls?.disable_sni,
  );
  if (p.tls?.utls?.enabled === false) p.tls = { ...p.tls, utls: undefined };
  const hybrid = real?.["support-x25519mlkem768"];
  if (hybrid != null)
    check(["true", "false", "1", "0"].includes(String(hybrid)));

  const info = {
    type: net === "udp" ? "tcp" : net,
    insecure: skip ? "1" : undefined,
    security: real ? "reality" : tls ? "tls" : null,
    sni: p.servername || p.sni || p.tls?.server_name,
    pbk: real?.["public-key"] || real?.public_key,
    sid: real?.["short-id"] || real?.short_id,
    fp: p["client-fingerprint"] || p.tls?.utls?.fingerprint,
    flow: p.flow,
    spx: p.spx,
    pqv: p.pqv,
    "support-x25519mlkem768": hybrid,
    mode: p.xhttp?.mode,
    packetEncoding: p["packet-encoding"] || p.packet_encoding,
    ...(scheme === "hysteria2"
      ? {
          ports: ranges && p.port ? ranges : undefined,
          pinSHA256: importedCertificatePins(p),
          hopInterval: p.hop_interval || p["hop-interval"],
          up: p.up_mbps || p.up,
          down: p.down_mbps || p.down,
        }
      : {}),
    path: p.xhttp?.path || p["ws-opts"]?.path || p.transport?.path,
    host:
      p.xhttp?.host ||
      p["ws-opts"]?.headers?.Host ||
      p.transport?.headers?.Host,
    serviceName:
      p["grpc-opts"]?.["grpc-service-name"] || p.transport?.service_name,
    obfs: p.obfs?.type || p.obfs,
    "obfs-password": p["obfs-password"] || p.obfs?.password,
  };
  const headers = p["ws-opts"]?.headers || p.transport?.headers;
  if (headers) {
    check(Object.keys(headers).every((k) => k.toLowerCase() === "host"));
    info.host = headers.Host || headers.host;
  }
  if (p.plugin) {
    check(
      scheme === "ss" &&
        ["obfs", "obfs-local", "v2ray-plugin"].includes(p.plugin),
    );
    info.plugin =
      (p.plugin === "obfs" ? "obfs-local" : p.plugin) +
      ";" +
      (p.plugin_opts ||
        Object.entries(p["plugin-opts"] || {})
          .map(([key, v]) => {
            const k =
              p.plugin === "obfs" && key === "mode"
                ? "obfs"
                : p.plugin === "obfs" && key === "host"
                  ? "obfs-host"
                  : key;
            return v === true ? k : k + "=" + v;
          })
          .join(";"));
  }
  const alpn = p.alpn || p.tls?.alpn;
  if (alpn) info.alpn = Array.isArray(alpn) ? alpn.join(",") : String(alpn);
  if (scheme === "tuic") {
    info.congestion_control =
      p.congestion_control || p["congestion-controller"];
    info.udp_relay_mode = p.udp_relay_mode || p["udp-relay-mode"];
  }
  if (!["vless", "vmess", "trojan"].includes(scheme)) delete info.type;
  if (!["vless", "vmess", "trojan", "http"].includes(scheme))
    delete info.security;
  for (const [k, v] of Object.entries(info))
    if (v != null && v !== "") q.set(k, v);
  if (scheme === "vmess") check(!real);
  if (scheme === "vmess")
    return (
      "vmess://" +
      b64(
        bytes(
          JSON.stringify({
            v: "2",
            ps: name,
            add: host,
            port,
            id: p.uuid,
            aid: p.alterId || p.alter_id || 0,
            scy: p.cipher || p.security || "auto",
            net: info.type,
            insecure: info.insecure,
            fp: info.fp,
            alpn: info.alpn,
            tls: tls ? "tls" : "",
            sni: info.sni,
            path: info.path || info.serviceName,
            host: info.host,
          }),
        ),
      )
    );
  let auth = encodeURIComponent(p.uuid || p.password || "");
  if (scheme === "ss") {
    check((p.cipher || p.method) && p.password);
    auth = (p.cipher || p.method).startsWith("2022-")
      ? encodeURIComponent(p.cipher || p.method) +
        ":" +
        encodeURIComponent(p.password)
      : b64(bytes((p.cipher || p.method) + ":" + p.password))
          .replaceAll("+", "-")
          .replaceAll("/", "_")
          .replace(/=+$/, "");
  }
  if (scheme === "tuic") {
    check(p.password && p.uuid);
    auth += ":" + encodeURIComponent(p.password);
  }
  if (["http", "socks5"].includes(scheme))
    auth = p.username ? encodeURIComponent(p.username) + ":" + auth : "";
  else check(auth);
  return (
    (scheme === "http" && tls ? "https" : scheme) +
    "://" +
    (auth ? auth + "@" : "") +
    (host.includes(":") ? "[" + host + "]" : host) +
    ":" +
    port +
    (q.size ? "?" + q.toString().replaceAll("+", "%20") : "") +
    "#" +
    encodeURIComponent(name)
  );
}
// Flatten Xray's current settings and older vnext/servers arrays. Never import
// inbound listeners, balancers or routing destinations as proxy credentials.
function xrayNodes(x, add, reject) {
  const st = x.streamSettings || {},
    s = x.settings || {},
    network = st.network || st.method || "tcp";
  check(
    !x.proxySettings && !st.sockopt?.dialerProxy && !st.finalmask?.tcp?.length,
  );
  const hy = x.protocol === "hysteria" && +s.version === 2;
  check(!st.finalmask?.udp?.length || hy);
  const type = hy ? "hysteria2" : x.protocol;
  const tls = st.security === "reality" ? st.realitySettings : st.tlsSettings;
  check(
    !tls?.pinnedPeerCertSha256 &&
      !tls?.pinnedPeerCertificateChainSha256 &&
      !tls?.pinnedPeerCertificateSha256 &&
      !tls?.certificates?.length,
  );
  check(!st.security || ["tls", "none", "reality"].includes(st.security));
  if (st.security === "reality") check(tls?.publicKey || tls?.password);
  const net = network === "raw" || hy ? "tcp" : network;
  const ws = st.wsSettings || {};
  const grpc = st.grpcSettings || {};
  check(
    !grpc.multiMode &&
      (!st.tcpSettings?.header || st.tcpSettings.header.type === "none"),
  );
  const extra = {};
  if (hy) {
    check(st.hysteriaSettings?.auth);
    for (const m of st.finalmask?.udp || []) {
      const v = m.settings || {};
      if (m.type === "udphop") {
        check(
          !extra.ports &&
            v.mode?.toLowerCase() === "intervalremote" &&
            v.remotePorts &&
            !v.remoteIPs?.length,
        );
        extra.ports = String(v.remotePorts);
        extra["hop-interval"] = v.interval;
      } else if (m.type === "salamander") {
        check(!extra.obfs && v.password);
        extra.obfs = "salamander";
        extra["obfs-password"] = v.password;
      } else throw Error("unsupported");
    }
    const q = st.finalmask?.quicParams;
    if (q) {
      extra.up = q.brutalUp;
      extra.down = q.brutalDown;
    }
  }
  const servers = s.vnext || s.servers || [s];
  check(Array.isArray(servers) && servers.length > 0 && servers.length <= 2500);
  for (const a of servers) {
    const users = a?.users || [a];
    if (!Array.isArray(users) || !users.length) {
      reject();
      continue;
    }
    for (const u of users) {
      try {
        const p = {
          ...extra,
          type,
          server: a.address,
          port: a.port,
          name: x.tag || a.address,
          uuid: u.id,
          username: u.user,
          password: hy ? st.hysteriaSettings.auth : (u.password ?? u.pass),
          method: u.method,
          flow: u.flow,
          encryption: u.encryption,
          cipher: type === "vmess" ? u.security : undefined,
          alterId: u.alterId,
          network: net,
          tls: ["tls", "reality"].includes(st.security),
          "skip-cert-verify": tls?.allowInsecure,
          servername: tls?.serverName,
          alpn: tls?.alpn,
          "client-fingerprint": tls?.fingerprint,
          "reality-opts":
            st.security === "reality"
              ? {
                  "public-key": tls.publicKey || tls.password,
                  "short-id": tls.shortId,
                }
              : undefined,
          spx: tls?.spiderX,
          pqv: tls?.mldsa65Verify,
        };
        if (net === "ws")
          p["ws-opts"] = {
            path: ws.path,
            headers: { ...ws.headers, ...(ws.host ? { Host: ws.host } : {}) },
          };
        if (net === "grpc")
          p["grpc-opts"] = { "grpc-service-name": grpc.serviceName };
        if (net === "xhttp") {
          const h = st.xhttpSettings || {};
          check(!h.extra);
          p.xhttp = h;
        }
        add(fromProxy(p));
      } catch (e) {
        reject(e);
      }
    }
  }
}

const separator =
  /(?:[,;，；|]?[ \t]+|[,;，；|])(?=(?:vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|socks5?|https?|wireguard|anytls):\/\/)/i;
const controls = new Set([
  "direct",
  "block",
  "dns",
  "selector",
  "urltest",
  "freedom",
  "blackhole",
  "loopback",
  "bypass",
  "reject",
  "loadbalance",
]);
function feedReader(src) {
  const nodes = [],
    seen = new Set(),
    providers = [],
    issues = [];
  let skipped = 0,
    duplicates = 0,
    count = 0,
    visited = 0;
  function reject(e) {
    if (e?.message === "size") throw e;
    skipped++;
    if (issues.length < 3)
      issues.push(
        e?.message === "unsupported"
          ? "不支持的传输或安全设置"
          : "协议、地址、凭据或参数错误",
      );
  }
  function add(url) {
    check(++count <= 5000, "size");
    try {
      check(validURI(url) && url.length <= 16000);
      const d = parseNode(url);
      if (seen.has(d.signature)) {
        duplicates++;
        return;
      }
      seen.add(d.signature);
      nodes.push({
        url,
        name: d.name || src + " " + (nodes.length + 1),
        type: d.scheme.toUpperCase(),
        src,
        uid: crypto.randomUUID(),
        ok: null,
      });
    } catch (e) {
      reject(e);
    }
  }
  function visit(v, depth = 0) {
    check(++visited <= 10000, "size");
    check(depth <= 8, "size");
    if (Array.isArray(v)) {
      check(v.length <= 5000, "size");
      for (const item of v) visit(item, depth + 1);
      return;
    }
    if (typeof v === "string") {
      read(v, depth + 1);
      return;
    }
    if (!v || typeof v !== "object") {
      reject();
      return;
    }
    if (controls.has(v.protocol || v.type)) return;
    if (v.proxies || v.outbounds || v["proxy-providers"]) {
      const list = v.outbounds || v.proxies;
      if (list) {
        check(Array.isArray(list));
        visit(list, depth + 1);
      }
      for (const p of Object.values(v["proxy-providers"] || {})) {
        if (p?.type === "inline" || (!p?.url && Array.isArray(p?.payload)))
          visit(p.payload, depth + 1);
        else if (p?.type === "http" && typeof p.url === "string")
          providers.push(p.url);
        else reject();
      }
      return;
    }
    if (v.add && v.id && v.port) {
      add("vmess://" + b64(bytes(JSON.stringify(v))));
      return;
    }
    if (v.type || v.protocol) {
      try {
        if (v.protocol) xrayNodes(v, add, reject);
        else add(fromProxy(v));
      } catch (e) {
        reject(e);
      }
      return;
    }
    if (v.method && v.server && v.server_port) {
      visit({ ...v, type: "ss", name: v.remarks }, depth + 1);
      return;
    }
    for (const k of [
      "nodes",
      "configs",
      "servers",
      "data",
      "payload",
      "links",
      "uri",
      "url",
    ]) {
      if (v[k] != null) {
        visit(v[k], depth + 1);
        return;
      }
    }
    if (v["proxy-groups"]) throw Error("provider");
    reject();
  }
  function read(text, depth = 0) {
    check(depth <= 8, "size");
    let body = text.trim();
    check(body.length <= 1000000, "size");
    if (!body) return;
    if (/^<(?:!doctype|html|head|body)/i.test(body)) throw Error("html");
    if (/^[\w+/=\s-]+$/.test(body) && !body.includes("://")) {
      try {
        body = decode(body.replace(/\s/g, "")).trim();
      } catch {
        const rows = body
          .split(/[\r\n]+/)
          .map((v) => v.trim())
          .filter(Boolean);
        if (rows.length > 1) {
          for (const row of rows) read(row, depth + 1);
          return;
        }
        reject();
        return;
      }
    }
    if (
      /^[{[]/.test(body) ||
      /^\s*(?:---\s*$|-\s+|(?:proxies|proxy-providers|outbounds|type|server|payload|nodes|proxy-groups)\s*:)/m.test(
        body,
      )
    ) {
      let data;
      try {
        data = JSON.parse(body);
      } catch {
        try {
          data = yaml(body, {
            schema: "failsafe",
            maxAliasCount: 32,
            merge: true,
            prettyErrors: false,
            logLevel: "silent",
          });
        } catch {
          throw Error("syntax");
        }
      }
      if (!data || typeof data !== "object") throw Error("syntax");
      visit(data, depth + 1);
      return;
    }
    for (const row of body.split(/[\r\n]+/)) {
      const line = row.trim();
      if (!line || line.startsWith("#") || line.startsWith("//")) continue;
      for (const part of line
        .replace(/[ \t]+/g, (m) => (m.length > 16 ? " " : m))
        .split(separator)) {
        const url = part.trim();
        if (!url) continue;
        if (isSubscriptionURL(url)) {
          reject();
          continue;
        }
        add(url);
      }
    }
  }
  function result() {
    check(
      nodes.length && nodes.length <= 2500,
      nodes.length ? "size" : "empty",
    );
    return { nodes, skipped, duplicates, issues };
  }
  return { read, result, providers };
}
export function isSubscriptionURL(raw) {
  const t = raw.trim();
  if (!/^https:\/\//i.test(t) || /\s/.test(t)) return false;
  try {
    const u = new URL(t);
    return !u.username && !u.password && (u.pathname !== "/" || !!u.search);
  } catch {
    return false;
  }
}
export function parseFeed(rawText, src) {
  const reader = feedReader(src);
  reader.read(rawText);
  check(!reader.providers.length, "provider");
  return reader.result();
}
export const importErrors = {
  provider:
    "配置引用外部节点集，请在「添加订阅或节点」中输入原订阅地址，或导入节点集文件",
  origin: "节点集不在同一 HTTPS 来源，请单独添加可信节点集地址",
  nested: "节点集嵌套、循环或数量超限",
  html: "返回网页而非节点，请检查订阅地址、登录限制或 User-Agent",
  syntax: "JSON 或 YAML 语法错误，请检查缩进、引号和文件完整性",
  empty: "没有可用节点，请检查协议、端口、凭据及订阅有效期",
  size: "订阅内容过大或节点过多",
  network: "请求失败，请检查原站证书、端口和网络",
  redirect: "订阅返回重定向，请填写最终 HTTPS 地址",
  timeout: "拉取超时，请检查原站可用性",
  childNetwork: "主配置已读取，但同源节点集请求失败",
  drop: "节点数减少超过一半，请核对后手动重新导入",
  partial: "部分节点解析失败且旧节点可能丢失，已取消覆盖",
  invalid: "配置或节点参数无效",
};
export function importMessage(e) {
  return Object.hasOwn(importErrors, e?.message)
    ? importErrors[e.message]
    : /^HTTP [45]\d\d$/.test(e?.message)
      ? e.message
      : importErrors.network;
}
export async function pull(state, a, env, fetcher = fetch) {
  const url = sourceURL(a.url, true);
  check(url.hostname !== env.PANEL_HOST && !isSubscriptionHost(url.hostname, env));
  const reader = feedReader(a.name),
    seen = new Set([url.href]),
    signal = AbortSignal.timeout(15000);
  let left = 1000000;
  async function get(u, child = false) {
    // Older Workers compatibility dates reject redirect: "error" before I/O.
    let r;
    try {
      r = await fetcher(u, {
        redirect: "manual",
        signal,
        headers: {
          "User-Agent":
            a.ua === "自动识别" ? (child ? "clash.meta" : "v2rayN/7.0") : a.ua,
        },
      });
    } catch {
      throw Error(
        signal.aborted ? "timeout" : child ? "childNetwork" : "network",
      );
    }
    check(!r.redirected && !(r.status >= 300 && r.status < 400), "redirect");
    check(r.ok, r.status >= 400 ? "HTTP " + r.status : "network");
    const text = await limited(r, left);
    left -= bytes(text).length;
    check(left >= 0, "size");
    check(text.trim(), "empty");
    reader.read(text);
    return r;
  }
  const r = await get(url);
  const refs = reader.providers.slice();
  check(refs.length <= 6, "nested");
  for (const ref of refs) {
    check(ref.trim() && !ref.includes("\\"), "invalid");
    const child = sourceURL(new URL(ref, url).href, true);
    check(child.origin === url.origin, "origin");
    check(child.href !== url.href, "nested");
    if (seen.has(child.href)) continue;
    seen.add(child.href);
    await get(child, true);
    check(reader.providers.length === refs.length, "nested");
  }
  const result = reader.result();
  mergeFeed(state, a, result);
  const usage = Object.fromEntries(
    (r.headers.get("subscription-userinfo") || "")
      .split(";")
      .map((x) => x.trim().split("=")),
  );
  if (
    +usage.total > 0 &&
    Number.isFinite(+usage.total) &&
    [usage.upload, usage.download].every(
      (v) => v == null || (+v >= 0 && Number.isFinite(+v)),
    )
  ) {
    a.total = +(usage.total / 1073741824).toFixed(2);
    a.used = +(
      ((+usage.upload || 0) + (+usage.download || 0)) /
      1073741824
    ).toFixed(2);
  }
}
export function mergeFeed(state, a, result, acceptDrop = false) {
  check(result.nodes.length > 0, "empty");
  const old = new Map(
    state.nodes
      .filter((n) => n.src === a.name)
      .map((n) => [n.originalKey || nodeKey(n.url), n]),
  );
  if (result.skipped && old.size) {
    const imported = new Set(result.nodes.map((n) => nodeKey(n.url)));
    if ([...old.keys()].some((k) => !imported.has(k))) throw Error("partial");
  }
  check(acceptDrop || old.size < 4 || result.nodes.length * 2 >= old.size, "drop");
  const others = state.nodes.filter((n) => n.src !== a.name);
  for (const n of result.nodes) {
    const prev = old.get(nodeKey(n.url));
    if (prev) {
      n.uid = prev.uid;
      if (prev.originalKey) Object.assign(n, prev);
    }
  }
  check(others.length + result.nodes.length <= 2500, "size");
  state.nodes = others.concat(result.nodes);
  a.time = new Date().toISOString().slice(5, 16).replace("T", " ") + " UTC";
  a.lastOK = Date.now();
  a.lastTry = a.lastOK;
  delete a.claimUntil;
  a.skipped = result.skipped;
  delete a.failure;
  a.failed = false;
}
export function due(s, a, now) {
  return a.mode !== "browser" && a.mode !== "manual" && nextUpdate(s, a, now) <= now;
}
export function nextUpdate(s, a, now) {
  const cycle = a.cycle === "跟随全局" ? s.period : a.cycle;
  const mins = {
    每天: 1440,
    每周: 10080,
    "1 小时": 60,
    "6 小时": 360,
    "12 小时": 720,
    "每 6 小时": 360,
    "每 12 小时": 720,
  }[cycle];
  if (!mins || !a.enabled || a.mode === "manual") return Infinity;
  const [h, m] = s.at.split(":").map(Number),
    shift = h * 60 + m + s.offset;
  const slot =
    (Math.floor((now / 60000 - shift) / mins) * mins + shift) * 60000;
  if (a.mode === "browser" && a.claimUntil > now) return a.claimUntil;
  if (!a.lastTry || a.lastTry < slot) return slot;
  return slot + (Math.floor((a.lastTry - slot) / (mins * 60000)) + 1) * mins * 60000;
}
