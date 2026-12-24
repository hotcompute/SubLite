import { check, bytes, b64, decode, sourceURL } from "./state.mjs";

export const supported = [
  "URI",
  "Base64",
  "Mihomo / Clash",
  "Stash",
  "sing-box",
  "Surge",
  "Shadowrocket",
  "Quantumult X",
  "Loon",
];
import { parseNode } from "./links.mjs";
const names = {
  ChatGPT: "聊天助手 · ChatGPT",
  Claude: "智能助手 · Claude",
  Gemini: "谷歌智能助手",
  Copilot: "编程助手",
  AI: "其他人工智能",
  Netflix: "奈飞",
  Disney: "迪士尼",
  YouTube: "油管视频",
  PrimeVideo: "亚马逊视频",
  Max: "华纳影视",
  Spotify: "音乐串流",
  TikTok: "海外短视频",
  Twitch: "游戏直播",
  Telegram: "电报消息",
  Social: "社交通讯",
  Developer: "开发工具",
  Google: "谷歌服务",
  Games: "游戏平台",
  Apple: "苹果服务",
  ChinaMedia: "国内影音",
  China: "国内网站",
};
const testURL = "https://www.gstatic.com/generate_204";
function parsed(n) {
  const d = parseNode(n.url);
  const a = d.user,
    b = d.password,
    server = d.host,
    port = Number(d.port);
  const type =
    { hy2: "hysteria2", https: "http", socks: "socks5" }[d.scheme] || d.scheme;
  const opts = new Map(d.params);
  const take = (key, def = "") => {
    const value = opts.get(key);
    opts.delete(key);
    return value ?? def;
  };
  const vm = d.style === "vmess";
  const net0 = take(vm ? "net" : "type", "tcp") || "tcp",
    net = net0 === "raw" ? "tcp" : net0;
  const security = take(vm ? "tls" : "security");
  const name =
    n.name
      .replace(/[,\r\n\[\]=#;|]/g, " ")
      .trim()
      .slice(0, 100) || "节点";
  let p = { name, type, server, port };
  if (!port) {
    check(type === "hysteria2");
    p.port = Number(d.port.split(/[,-]/)[0]);
    p.ports = d.port;
  }
  if (!["tcp", "ws", "grpc"].includes(net)) throw Error("不支持此传输方式");
  if (
    security === "none" &&
    ["trojan", "anytls", "tuic", "hysteria2"].includes(type)
  )
    throw Error("无法禁用此协议的 TLS");
  if (!["", "none", "tls", "reality"].includes(security))
    throw Error("不支持此安全模式");
  for (const k of [
    "insecure",
    "allowInsecure",
    "skip-cert-verify",
    "allow_insecure",
  ]) {
    if (!["", "0", "false"].includes(take(k).toLowerCase()))
      throw Error("拒绝关闭证书验证");
  }
  if (net !== "tcp" && !["vless", "vmess", "trojan"].includes(type))
    throw Error("此协议不支持该传输");
  if (["vless", "vmess"].includes(type)) {
    p.uuid = a;
    p.network = net;
    if (vm) {
      take("v");
      check(["", "none"].includes(take("type")));
    }
    if (type === "vmess") {
      p.alterId = +take("aid");
      p.cipher = take("scy") || take("encryption") || "auto";
    } else {
      const flow = take("flow");
      if (flow) {
        check(
          flow === "xtls-rprx-vision" &&
            net === "tcp" &&
            ["tls", "reality"].includes(security),
        );
        p.flow = flow;
      }
      check(["", "none"].includes(take("encryption")));
      check(["", "none"].includes(take("headerType")));
    }
  } else if (type === "ss") {
    p.cipher = a;
    p.password = b;
    const plugin = take("plugin");
    if (plugin) {
      const [kind, ...args] = plugin.split(";");
      check(["obfs-local", "simple-obfs", "v2ray-plugin"].includes(kind));
      p.plugin = kind === "v2ray-plugin" ? kind : "obfs";
      const fields = {};
      for (const arg of args) {
        if (!arg) continue;
        const [key, ...tokens] = arg.split("="),
          value = tokens.join("=");
        const k = { obfs: "mode", "obfs-host": "host" }[key] || key;
        check(
          ["host", "mode", "path", "tls", "mux"].includes(k) &&
            !Object.hasOwn(fields, k),
        );
        fields[k] = ["tls", "mux"].includes(k)
          ? !["false", "0"].includes(value)
          : value;
      }
      p["plugin-opts"] = fields;
    }
  } else if (["trojan", "hysteria2", "anytls"].includes(type)) {
    p.password = b;
  } else if (type === "tuic") {
    p.uuid = a;
    p.password = b;
    const cc = take("congestion_control") || take("congestion-controller"),
      relay = take("udp_relay_mode") || take("udp-relay-mode");
    if (cc) {
      check(["cubic", "bbr", "new_reno"].includes(cc));
      p["congestion-controller"] = cc;
    }
    if (relay) {
      check(["native", "quic"].includes(relay));
      p["udp-relay-mode"] = relay;
    }
  } else if (["http", "socks5"].includes(type)) {
    if (a) p.username = a;
    if (b) p.password = b;
  } else throw Error("协议仅支持原始链接");
  const host = net === "ws" ? take("host") : "";
  if (net === "ws") {
    p.network = "ws";
    p["ws-opts"] = {
      path: take("path") || "/",
      ...(host ? { headers: { Host: host } } : {}),
    };
  }
  if (net === "grpc") {
    check(["", "gun"].includes(take("mode")));
    p.network = "grpc";
    p["grpc-opts"] = { "grpc-service-name": take(vm ? "path" : "serviceName") };
  }
  if (
    security === "tls" ||
    security === "reality" ||
    d.scheme === "https" ||
    ["trojan", "tuic", "hysteria2", "anytls"].includes(type)
  ) {
    check(type !== "ss" && type !== "socks5");
    if (["vmess", "vless", "http"].includes(type)) p.tls = true;
    const sni = take("sni") || take("peer") || (vm ? host : ""),
      fp = take("fp"),
      alpn = take("alpn");
    if (sni) {
      check(/^[a-z0-9.:-]+$/i.test(sni));
    }
    if (sni) p[["vless", "vmess"].includes(type) ? "servername" : "sni"] = sni;
    if (fp) p["client-fingerprint"] = fp;
    if (alpn) {
      p.alpn = alpn.split(",");
      check(p.alpn.every((x) => /^[a-zA-Z\d./_-]+$/.test(x)));
    }
    if (security === "reality") {
      check(["vless", "vmess", "trojan"].includes(type));
      p["reality-opts"] = {
        "public-key": take("pbk"),
        "short-id": take("sid"),
      };
      p["client-fingerprint"] = fp || "chrome";
    }
  }
  if (type === "hysteria2" && opts.get("obfs")) {
    check(take("obfs") === "salamander");
    p.obfs = "salamander";
    p["obfs-password"] = take("obfs-password");
  }
  for (const [k, v] of opts) if (v !== "") throw Error("未映射参数 " + k);
  return p;
}
function sing(p) {
  const type = { ss: "shadowsocks", socks5: "socks" }[p.type] || p.type;
  const v = { tag: p.name, type, server: p.server, server_port: p.port };
  for (const k of ["username", "uuid", "password", "flow"])
    if (p[k]) v[k] = p[k];
  if (type === "shadowsocks") {
    v.method = p.cipher;
    if (p.plugin) {
      v.plugin = p.plugin === "obfs" ? "obfs-local" : p.plugin;
      v.plugin_opts = Object.entries(p["plugin-opts"])
        .map(([k, val]) => {
          const key =
            p.plugin === "obfs" && k === "mode"
              ? "obfs"
              : p.plugin === "obfs" && k === "host"
                ? "obfs-host"
                : k;
          return val === true ? key : key + "=" + val;
        })
        .join(";");
    }
  }

  if (type === "vmess") {
    v.security = p.cipher;
    v.alter_id = p.alterId;
  }
  if (p.tls || ["trojan", "tuic", "hysteria2", "anytls"].includes(type)) {
    v.tls = {
      enabled: true,
      server_name: p.servername || p.sni || p.server,
      alpn: p.alpn,
    };
    if (p["client-fingerprint"])
      v.tls.utls = { enabled: true, fingerprint: p["client-fingerprint"] };
    const r = p["reality-opts"];
    if (r)
      v.tls.reality = {
        enabled: true,
        public_key: r["public-key"],
        short_id: r["short-id"],
      };
  }
  if (p.ports) {
    delete v.server_port;
    v.server_ports = p.ports
      .split(",")
      .map((s) => (s.includes("-") ? s.replace("-", ":") : s + ":" + s));
  }
  if (p["congestion-controller"])
    v.congestion_control = p["congestion-controller"];
  if (p["udp-relay-mode"]) v.udp_relay_mode = p["udp-relay-mode"];
  if (p.obfs) v.obfs = { type: p.obfs, password: p["obfs-password"] };
  if (p.network === "ws") v.transport = { type: "ws", ...p["ws-opts"] };
  if (p.network === "grpc")
    v.transport = {
      type: "grpc",
      service_name: p["grpc-opts"]["grpc-service-name"],
    };
  return v;
}
function ini(p, fmt) {
  const {
    type,
    server,
    port,
    password = "",
    cipher = "",
    username = "",
    name,
    uuid = "",
    network = "tcp",
  } = p;
  const host = p["ws-opts"]?.headers?.Host || "",
    path = p["ws-opts"]?.path || "",
    sni = p.sni || p.servername || "";
  const fields = [
    server,
    password,
    cipher,
    username,
    name,
    uuid,
    host,
    path,
    sni,
    p["grpc-opts"]?.["grpc-service-name"] || "",
  ];
  check(
    fields.every(
      (s) => !/[|\r\n,\x00-\x1f;#\[\]"\\]/.test(s) && s.trim() === s,
    ),
  );
  check(
    !p.plugin &&
      !p.ports &&
      !p.obfs &&
      !p["reality-opts"] &&
      !p["client-fingerprint"] &&
      !p.flow &&
      !p["congestion-controller"] &&
      !p["udp-relay-mode"],
  );
  const addr = server.includes(":") ? "[" + server + "]" : server;
  const ws = network === "ws",
    tls = p.tls || type === "trojan";
  if (fmt === "Loon") {
    const proto = {
      ss: "Shadowsocks",
      trojan: "Trojan",
      vmess: "VMess",
      vless: "VLESS",
      http: p.tls ? "HTTPS" : "HTTP",
      socks5: "SOCKS5",
      hysteria2: "Hysteria2",
      anytls: "AnyTLS",
    }[type];
    check(proto);
    const parts = [name + " = " + proto, addr, port];
    if (["vmess", "ss"].includes(type)) parts.push(cipher);
    if (["http", "socks5"].includes(type)) {
      if (username || password)
        parts.push('"' + username + '"', '"' + password + '"');
    } else parts.push('"' + (uuid || password) + '"');
    if (type === "vmess") parts.push("alterId=" + p.alterId);
    if (["vmess", "vless", "trojan"].includes(type))
      parts.push("transport=" + network);
    if (ws) {
      parts.push("path=" + path);
      if (host) parts.push("host=" + host);
    }
    if (network === "grpc")
      parts.push("grpc-service-name=" + p["grpc-opts"]["grpc-service-name"]);
    if (p.tls && type !== "http") parts.push("over-tls=true");
    if (sni) parts.push("sni=" + sni);
    if (p.alpn) parts.push('alpn="' + p.alpn.join(",") + '"');
    return parts.join(",");
  }
  check(!p.alpn && network !== "grpc");
  if (fmt === "Quantumult X") {
    check(["ss", "trojan", "vmess", "http"].includes(type) && !p.alterId);
    const parts = [
      (type === "ss" ? "shadowsocks" : type) + "=" + addr + ":" + port,
    ];
    if (type === "ss" || type === "vmess") parts.push("method=" + cipher);
    if (username) parts.push("username=" + username);
    if (password || uuid) parts.push("password=" + (uuid || password));
    if (ws) {
      check(type === "vmess" && (!sni || sni === (host || server)));
      parts.push("obfs=" + (tls ? "wss" : "ws"), "obfs-uri=" + path);
      if (host) parts.push("obfs-host=" + host);
    } else if (type === "vmess" && tls) {
      parts.push("obfs=over-tls");
      if (sni) parts.push("obfs-host=" + sni);
    } else if (tls) {
      parts.push("over-tls=true");
      if (sni) parts.push("tls-host=" + sni);
    }
    return [...parts, "tag=" + name].join(", ");
  }
  check(
    ["ss", "trojan", "vmess", "http", "socks5"].includes(type) && !p.alterId,
  );
  const parts = [
    name + " = " + (type === "http" && tls ? "https" : type),
    addr,
    port,
  ];
  if (type === "ss") parts.push("encrypt-method=" + cipher);
  if (type === "vmess") {
    check(["auto", "aes-128-gcm", "chacha20-poly1305"].includes(cipher));
    parts.push("username=" + uuid, "vmess-aead=true");
    if (cipher !== "auto") parts.push("encrypt-method=" + cipher);
    if (tls) parts.push("tls=true");
  }
  if (username) parts.push("username=" + username);
  if (password) parts.push("password=" + password);
  if (sni) parts.push("sni=" + sni);
  if (ws) {
    parts.push("ws=true", "ws-path=" + path);
    if (host) parts.push("ws-headers=Host:" + host);
  }
  return parts.join(", ");
}
function clauses(rule) {
  const t = rule.content.trim();
  if (t.startsWith("https://")) return [];
  if (t.startsWith("{"))
    return JSON.parse(t).rules.flatMap((r) =>
      ["domain", "domain_suffix", "ip_cidr"].flatMap((k) =>
        [r[k] || []].flat().map((v) => [k.toUpperCase().replace("_", "-"), v]),
      ),
    );
  return t
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/^-\s*/, "").split(",").slice(0, 2))
    .map(([k, d]) => [k.replace(/^HOST/, "DOMAIN"), d]);
}
const safeClause = ([k, d]) =>
  ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"].includes(
    k,
  ) &&
  typeof d === "string" &&
  /^[a-zA-Z0-9_:.\/-]{1,253}$/.test(d);
export function format(state, sub, fmt) {
  check(supported.includes(fmt), "format");
  const scoped = new Set(sub.ids || []),
    seen = new Set();
  const nodes = state.nodes.filter((n) => {
    if (
      n.ok === false ||
      state.sources.some((a) => a.name === n.src && !a.enabled)
    )
      return false;
    if (sub.ids ? !scoped.has(n.uid) : sub.src !== "全部" && sub.src !== n.src)
      return false;
    const key = n.url.split("#")[0];
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  check(nodes.length, "empty");
  if (["URI", "Base64"].includes(fmt)) {
    const raw = nodes.map((n) => n.url).join("\n");
    return { body: fmt === "URI" ? raw : b64(bytes(raw)), skipped: 0 };
  }
  const clash = ["Mihomo / Clash", "Stash"].includes(fmt),
    sb = fmt === "sing-box",
    qx = fmt === "Quantumult X";
  const main = "节点选择",
    manual = "手动选择",
    auto = "自动选择",
    test = sub.autoTest !== false;
  const pairs = [],
    warnings = [],
    used = new Set([
      main,
      manual,
      auto,
      "DIRECT",
      "REJECT",
      "direct",
      "block",
      ...Object.values(names),
    ]);
  for (const n of nodes) {
    try {
      const p = parsed(n),
        base = p.name;
      for (let j = 2; used.has(p.name); j++) p.name = base + " " + j;
      if (!clash && !sb) ini(p, fmt);
      if (fmt === "Stash" && p["reality-opts"])
        throw Error("此格式未适配 Reality");
      pairs.push({ n, p });
      used.add(p.name);
    } catch (err) {
      if (warnings.length < 8)
        warnings.push(
          n.name.slice(0, 50) +
            "：" +
            (err.message === "invalid" ? "参数组合不兼容" : err.message),
        );
    }
  }
  if (!pairs.length) {
    const e = Error("empty");
    e.warnings = warnings;
    throw e;
  }
  const pool = pairs.map((x) => x.p.name);
  const options = test ? [auto, manual] : [manual];
  const groups = [
    { name: main, members: [...options, ...pool] },
    { name: manual, members: pool },
  ];
  if (test) groups.push({ name: auto, members: pool, auto: true });
  const rules = [],
    remote = {},
    singSets = [];
  for (const e of sub.external || []) {
    const x = [...(state.catalog || []), ...(state.custom || [])].find(
      (r) => r.id === e.id && r.fmt === fmt,
    );
    if (!x) continue;
    const target = e.target || e.policy;
    let to = { 直连: "DIRECT", 拒绝: "REJECT", 代理: main }[target];
    if (
      to === main &&
      x.id === "smart-" + fmt + "-" + x.group &&
      Object.hasOwn(names, x.group) &&
      !groups.some((g) => g.name === names[x.group])
    ) {
      to = names[x.group];
      used.add(to);
      groups.push({ name: to, members: [main, ...options, ...pool] });
    }
    if (!to) {
      const match = state.subs.find((t) => "c:" + t.id === target);
      const members = pairs
        .filter(
          ({ n, p }) =>
            target === "n:" + n.uid ||
            target === "g:来源 · " + n.src ||
            target.toLowerCase() === "g:协议 · " + p.type ||
            (target.startsWith("g:地区 · ") &&
              n.name.includes(target.split(" ").pop())) ||
            match?.ids?.includes(n.uid),
        )
        .map((x) => x.p.name);
      check(members.length, "target");
      if (members.length === 1) to = members[0];
      else {
        to = "自定义组 " + groups.length;
        while (used.has(to)) to += "组";
        used.add(to);
        groups.push({ name: to, members });
      }
    }
    if (x.content.startsWith("https://")) {
      const u = sourceURL(x.content);
      const tag = "set" + (Object.keys(remote).length + singSets.length);
      if (clash) {
        remote[tag] = {
          type: "http",
          behavior: x.kind.includes("domain") ? "domain" : "classical",
          format: u.pathname.endsWith(".list") ? "text" : "yaml",
          url: u.href,
          path: "./rules/" + tag + ".yaml",
          interval: 86400,
        };
        rules.push(["RULE-SET", tag, to]);
      } else if (sb) {
        singSets.push({
          type: "remote",
          tag,
          format: u.pathname.endsWith(".srs") ? "binary" : "source",
          url: u.href,
          download_detour: "direct",
        });
        rules.push(["RULE-SET", tag, to]);
      } else if (!qx && !/[,\s]/.test(u.href))
        rules.push(["RULE-SET", u.href, to]);
      else throw Error("format");
    } else
      for (const [k, d] of clauses(x).filter(safeClause))
        rules.push([k, d, to]);
  }
  const skipped = nodes.length - pairs.length;
  if (clash)
    return {
      skipped,
      warnings,
      body:
        Object.entries({
          proxies: pairs.map((x) => x.p),
          "proxy-groups": groups.map((g) => ({
            name: g.name,
            type: g.auto ? "url-test" : "select",
            proxies: g.members,
            ...(g.auto
              ? { url: testURL, interval: 600, tolerance: 80, lazy: true }
              : {}),
          })),
          "rule-providers": remote,
          rules: [...rules.map((r) => r.join(",")), "MATCH," + main],
        })
          .map(([key, value]) => key + ": " + JSON.stringify(value))
          .join("\n") + "\n",
    };
  if (sb)
    return {
      skipped,
      warnings,
      body: JSON.stringify(
        {
          outbounds: [
            ...groups.map((g) => ({
              type: g.auto ? "urltest" : "selector",
              tag: g.name,
              outbounds: g.members,
              ...(g.auto
                ? { url: testURL, interval: "10m", tolerance: 80 }
                : {}),
            })),
            { type: "direct", tag: "direct" },
            ...pairs.map((x) => sing(x.p)),
          ],
          route: {
            final: main,
            rule_set: singSets,
            rules: rules.map(([k, d, to]) => ({
              [{ "IP-CIDR6": "ip_cidr" }[k] ||
              k.toLowerCase().replace("-", "_")]: [d],
              ...(to === "REJECT"
                ? { action: "reject" }
                : {
                    action: "route",
                    outbound: to === "DIRECT" ? "direct" : to,
                  }),
            })),
          },
        },
        null,
        2,
      ),
    };
  const lines = pairs.map((x) => ini(x.p, fmt)),
    mapTarget = (x) =>
      qx && ["REJECT", "DIRECT"].includes(x) ? x.toLowerCase() : x;
  const filters = rules.map(([k, d, t]) =>
    [qx ? k.replace("DOMAIN", "host").toLowerCase() : k, d, mapTarget(t)].join(
      ",",
    ),
  );
  const policies = groups.map((g) => {
    const list = g.members.join(", ");
    if (qx)
      return g.auto
        ? "url-latency-benchmark=" +
            g.name +
            ", " +
            list +
            ", check-interval=600, tolerance=80"
        : "static=" + g.name + ", " + list;
    if (!g.auto) return g.name + " = select, " + list;
    return (
      g.name +
      " = url-test, " +
      list +
      (fmt === "Surge"
        ? ", interval=600, tolerance=80"
        : ", url=" + testURL + ", interval=600, tolerance=80")
    );
  });
  return {
    skipped,
    warnings,
    body: [
      qx ? "[server_local]" : "[Proxy]",
      ...lines,
      qx ? "[policy]" : "[Proxy Group]",
      ...policies,
      qx ? "[filter_local]" : "[Rule]",
      ...filters,
      (qx ? "final," : "FINAL,") + main,
    ].join("\n"),
  };
}
