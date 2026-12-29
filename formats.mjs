import { check, bytes, b64, decode, sourceURL } from "./state.mjs";

import { smartBindings, smartCatalog, subscriptionTemplate, supported } from "./presets.mjs";
import { childPolicyServices, clientPolicy, defaultPolicyDomains, detailedPolicyDomains, detailedPolicyParents, policyServices, stablePolicy } from "./policy.mjs";
import { parserFields, resourceParser, ruleMirror } from "./distribution.mjs";
export { supported };
import { parseNode, canonicalParams } from "./links.mjs";
import { appendLoonDNS, clashDNS, defaultNodeDNS, inetDNS, nodeDNSPolicies, proxyDomainNames, singDNS, xrayDNS } from "./dns.mjs";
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
const builtinTargets = { 直连: "DIRECT", 拒绝: "REJECT", 代理: "节点选择" };
const builtinCatalogs = new Map(supported.map(fmt =>
  [fmt, new Map(smartCatalog.filter(rule => rule.fmt === fmt).map(rule => [rule.id, rule]))]));
const builtinBindings = new Map(supported.map(fmt => [fmt, smartBindings(fmt)]));
function certificateHashes(value) {
  const list = String(value)
    .split(",")
    .map((x) => x.trim().replaceAll(":", ""))
    .filter(Boolean);
  check(
    list.length > 0 && list.every((x) => /^[a-f0-9]{64}$/i.test(x)),
    "证书指纹格式无效",
  );
  return list.map((x) => x.toLowerCase());
}
function parsed(n, fmt) {
  const d = parseNode(n.url);
  const a = d.user,
    b = d.password,
    server = d.host,
    port = Number(d.port);
  const type =
    { hy2: "hysteria2", https: "http", socks: "socks5" }[d.scheme] || d.scheme;
  const opts = new Map(Object.entries(canonicalParams(d)));
  const take = (key, def = "") => {
    const value = opts.get(key);
    opts.delete(key);
    return value ?? def;
  };
  const vm = d.style === "vmess";
  const net0 = take(vm ? "net" : "type", "tcp") || "tcp",
    net = net0 === "raw" ? "tcp" : net0;
  let security = take(vm ? "tls" : "security");
  const name =
    n.name
      .replace(/[,\r\n\[\]=#;|]/g, " ")
      .trim()
      .slice(0, 100) || "节点";
  let p = { name, type, server, port };
  Object.defineProperty(p, "ignored", { value: [], enumerable: false });
  const ignore = (field, security = false) =>
    p.ignored.push({ field, security });
  if (type === "hysteria2") {
    const ports = take("ports"),
      hop = take("hopInterval");
    if (ports) {
      p.ports = ports;
      p["hop-interval"] = Number(hop || 30);
    }
    for (const k of ["up", "down"]) {
      const rate = take(k);
      if (rate) {
        check(/^[1-9]\d{0,5}(?: Mbps)?$/i.test(rate));
        p[k] = parseInt(rate, 10) + " Mbps";
      }
    }
  }
  if (!port) {
    check(type === "hysteria2", "缺少端口");
    p.port = Number(d.port.split(/[,-]/)[0]);
    p.ports = d.port;
  }
  if (fmt === "Xray" && net === "xhttp") {
    const mode = take("mode") || "auto";
    check(["auto", "stream-up", "stream-one", "packet-up"].includes(mode));
    p.xhttp = { mode, host: take("host"), path: take("path") || "/" };
  } else if (!["tcp", "ws", "grpc"].includes(net))
    throw Error("当前格式不支持此传输方式：" + net);
  const quicSecurity = take("quicSecurity");
  take("quicKey");
  if (quicSecurity && quicSecurity !== "none") ignore("quicSecurity");
  const headerType = vm ? take("type") : take("headerType");
  if (headerType && headerType !== "none")
    throw Error("当前格式不支持 headerType=" + headerType);
  if (
    security === "none" &&
    ["trojan", "anytls", "tuic", "hysteria2"].includes(type)
  )
    throw Error("无法禁用此协议的 TLS");
  if (security === "xtls") security = "tls";
  if (!["", "none", "tls", "reality"].includes(security))
    throw Error("不支持此安全模式 " + security);
  const insecure = take("insecure");
  if (!["", "0", "1"].includes(insecure)) throw Error("证书验证参数无效");
  if (net !== "tcp" && !["vless", "vmess", "trojan"].includes(type))
    throw Error("此协议不支持该传输");
  if (["vless", "vmess"].includes(type)) {
    p.uuid = a;
    p.network = net;
    if (vm) take("v");
    if (type === "vmess") {
      p.alterId = +take("aid");
      p.cipher = take("scy") || take("encryption") || "auto";
    } else {
      const packet = take("packetEncoding");
      if (packet) {
        check(["xudp", "packetaddr"].includes(packet));
        p["packet-encoding"] = packet;
      }
      const flow = take("flow");
      if (flow) {
        check(
          flow === "xtls-rprx-vision" &&
            net === "tcp" &&
            ["tls", "reality"].includes(security),
          "不支持的 VLESS 流控 " + flow,
        );
        p.flow = flow;
      }
      check(
        ["", "none"].includes(take("encryption")),
        "当前格式不支持此 VLESS 加密方式",
      );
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
  } else throw Error("当前格式不支持协议 " + type);
  const host = net === "ws" ? take("host") : "";
  if (net === "ws") {
    p.network = "ws";
    p["ws-opts"] = {
      path: take("path") || "/",
      ...(host ? { headers: { Host: host } } : {}),
    };
  }
  if (net === "grpc") {
    const mode = take("mode");
    check(["", "gun", "multi"].includes(mode), "不支持的 gRPC 模式 " + mode);
    if (mode === "multi") {
      if (["Xray", "Surge"].includes(fmt)) p.grpcMulti = true;
      else ignore("gRPC multi");
    }
    const authority = take("authority");
    if (authority) {
      if (["Xray", "Surge"].includes(fmt)) p.grpcAuthority = authority;
      else ignore("authority");
    }
    p.network = "grpc";
    const path = vm ? take("path") : "",
      svc = take("serviceName");
    if (path && svc && path !== svc) throw Error("服务名冲突");
    p["grpc-opts"] = { "grpc-service-name": svc || path };
  }
  const pcs = take("pcs"), vcn = take("vcn"), ech = take("ech");
  const pins = pcs ? certificateHashes(pcs) : null;
  if (
    security === "tls" ||
    security === "reality" ||
    d.scheme === "https" ||
    ["trojan", "tuic", "hysteria2", "anytls"].includes(type)
  ) {
    if (insecure === "1" && security !== "reality" && fmt !== "Xray")
      p["skip-cert-verify"] = true;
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
      check(
        ["vless", "vmess", "trojan"].includes(type),
        "REALITY 仅支持 VLESS、VMess、Trojan",
      );
      p["reality-opts"] = {
        "public-key": take("pbk"),
        "short-id": take("sid"),
      };
      const hybrid = take("support-x25519mlkem768");
      if (hybrid) {
        check(
          ["1", "0", "true", "false"].includes(hybrid),
          "REALITY 混合密钥交换参数无效",
        );
        if (fmt === "Mihomo / Clash" || fmt === "Stash")
          p["reality-opts"]["support-x25519mlkem768"] = ["1", "true"].includes(
            hybrid,
          );
        else if (["1", "true"].includes(hybrid)) p.hybridHint = true;
      }
      const spx = take("spx"),
        pqv = take("pqv");
      if (fmt === "Xray") {
        if (spx) {
          check(
            spx.startsWith("/") && !/%(?![0-9a-f]{2})/i.test(spx),
            "spx 参数无效",
          );
          p.spiderX = spx;
        }
        if (pqv) {
          check(
            /^[A-Za-z0-9_-]{2603}$/.test(pqv),
            "pqv 后量子公钥长度无效",
          );
          p.mldsa65Verify = pqv;
        }
      } else if (fmt === "Surge") {
        if (spx && spx !== "/") ignore("spx");
        if (pqv) {
          check(
            /^[A-Za-z0-9_-]{2603}$/.test(pqv),
            "pqv 后量子公钥长度无效",
          );
          p.realityVerify = pqv;
        }
      } else {
        if (spx && spx !== "/") ignore("spx");
        if (pqv) ignore("pqv", true);
      }
      p["client-fingerprint"] = fp || "chrome";
    }
    if (security !== "reality") {
      if (pins) {
        if (fmt === "Mihomo / Clash") {
          if (pins.length === 1) {
            p.fingerprint = pins[0];
            if (type === "hysteria2") delete p["skip-cert-verify"];
          } else ignore("证书指纹(多值)", true);
        } else if (fmt === "Stash") {
          if (pins.length === 1) p["server-cert-fingerprint"] = pins[0];
          else ignore("证书指纹(多值)", true);
        } else if (["Surge", "Loon", "Quantumult X"].includes(fmt)) {
          if (pins.length === 1) p.certPins = pins;
          else ignore("证书指纹(多值)", true);
        } else if (fmt === "sing-box" && type === "hysteria2") {
          p.certPins = pins;
          delete p["skip-cert-verify"];
        } else if (fmt === "Xray") {
          p.certPins = pins;
        } else ignore("证书指纹", true);
      }
      if (vcn) {
        if (fmt === "Mihomo / Clash") p["name-cert-verify"] = vcn;
        else if (fmt === "Xray" || fmt === "Surge" || fmt === "Quantumult X")
          p.verifyName = vcn;
        else ignore("vcn", true);
      }
      if (ech) {
        if (fmt === "Mihomo / Clash" || fmt === "Stash")
          p["ech-opts"] = { enable: true, config: ech };
        else if (fmt === "Xray" || fmt === "Surge") p.ech = ech;
        else ignore("ech", true);
      }
    } else {
      if (pins) ignore("pcs", true);
      if (vcn) ignore("vcn", true);
      if (ech) ignore("ech", true);
    }
  } else {
    if (pins) ignore("pcs", true);
    if (vcn) ignore("vcn", true);
    if (ech) ignore("ech", true);
  }
  if (type === "hysteria2" && opts.get("obfs")) {
    check(take("obfs") === "salamander");
    p.obfs = "salamander";
    p["obfs-password"] = take("obfs-password");
  }
  for (const key of ["remarks", "remark", "group", "region", "label", "emoji"])
    take(key);
  for (const [k, v] of opts) if (v !== "") ignore(k);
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
      insecure: p["skip-cert-verify"],
      enabled: true,
      server_name: p.servername || p.sni || p.server,
      alpn: p.alpn,
    };
    if (p.certPins) v.tls.certificate_sha256 = p.certPins.map(pin =>
      b64(Uint8Array.from(pin.match(/../g), pair => Number.parseInt(pair, 16))));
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
  if (p["packet-encoding"]) v.packet_encoding = p["packet-encoding"];
  if (p.up) v.up_mbps = parseInt(p.up, 10);
  if (p.down) v.down_mbps = parseInt(p.down, 10);
  if (p.ports) {
    v.hop_interval = p["hop-interval"] + "s";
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
function surgeFingerprint(value) {
  const fp = String(value).toLowerCase().trim().replace(/^hello/, "");
  const base = fp.replace(/[\d_]+$/, "");
  if (["auto", "apple-26", "chromium-155", "none"].includes(fp)) return fp;
  if (["chrome", "edge", "android", "360", "qq"].includes(base))
    return "chromium-155";
  if (["safari", "ios"].includes(base)) return "apple-26";
  if (
    ["firefox", "golang", "random", "randomized", "randomizedalpn", "randomizednoalpn"].includes(
      base,
    )
  )
    return "auto";
  throw Error("Surge 不支持此客户端指纹");
}
function loonFingerprint(value) {
  const fp = String(value).toLowerCase().trim();
  if (
    ["global", "default", "safari-ios18", "safari-ios-26", "chrome", "chrome147"].includes(
      fp,
    )
  )
    return fp;
  if (["chrome", "edge", "android", "360", "qq"].includes(fp)) return "chrome";
  if (["safari", "ios"].includes(fp)) return "safari-ios-26";
  if (["firefox", "golang", "random", "randomized"].includes(fp))
    return "default";
  throw Error("Loon 不支持此客户端指纹");
}
function ignoreField(p, field, security = false) {
  if (p.ignored) p.ignored.push({ field, security });
}
function protocolLabel(type) {
  return (
    {
      hysteria2: "Hysteria2",
      tuic: "TUIC",
      anytls: "AnyTLS",
      ss: "Shadowsocks",
      vmess: "VMess",
      vless: "VLESS",
      trojan: "Trojan",
      http: "HTTP",
      socks5: "SOCKS5",
    }[type] || type
  );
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
    "节点名称或参数包含当前客户端配置不支持的字符",
  );
  const addr = server.includes(":") ? "[" + server + "]" : server;
  const ws = network === "ws",
    tls =
      p.tls ||
      type === "trojan" ||
      type === "hysteria2" ||
      type === "anytls",
    reality = p["reality-opts"];
  if (fmt === "Loon") {
    if (type === "hysteria2") {
      const parts = [name + " = Hysteria2", addr, port, '"' + password + '"'];
      if (p["skip-cert-verify"]) parts.push("skip-cert-verify=true");
      if (sni) parts.push("sni=" + sni);
      parts.push("udp=true");
      if (p.obfs) {
        check(p.obfs === "salamander", "Loon 仅支持 Salamander 混淆");
        parts.push("salamander-password=" + p["obfs-password"]);
      }
      if (p.ports) parts.push('server-ports="' + p.ports + '"');
      if (p["hop-interval"]) parts.push("hop-interval=" + p["hop-interval"]);
      if (p.down) parts.push("download-bandwidth=" + parseInt(p.down, 10));
      if (p.up) ignoreField(p, "up");
      if (p.certPins) parts.push("tls-cert-sha256=" + p.certPins[0]);
      if (p.alpn) parts.push('alpn="' + p.alpn.join(",") + '"');
      if (p["client-fingerprint"]) ignoreField(p, "客户端指纹");
      return parts.join(",");
    }
    check(
      ["tcp", "ws"].includes(network),
      "Loon 当前格式不支持此传输方式：" + network,
    );
    const proto = {
      ss: "Shadowsocks",
      trojan: "Trojan",
      vmess: "VMess",
      vless: "VLESS",
      http: tls ? "HTTPS" : "HTTP",
      socks5: "SOCKS5",
      anytls: "AnyTLS",
    }[type];
    if (!proto) throw Error("当前客户端不支持协议 " + protocolLabel(type));
    if (type === "ss" && p.plugin)
      throw Error("Loon 当前格式不支持 Shadowsocks 插件");
    if (p["packet-encoding"]) ignoreField(p, "packet-encoding");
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
    if (p.flow) parts.push("flow=" + p.flow);
    if (tls && type !== "http") parts.push("over-tls=true");
    if (sni) parts.push("sni=" + sni);
    if (reality) {
      if (!reality["public-key"]) throw Error("REALITY 缺少公钥");
      parts.push('public-key="' + reality["public-key"] + '"');
      if (reality["short-id"]) parts.push("short-id=" + reality["short-id"]);
    }
    if (p["skip-cert-verify"]) parts.push("skip-cert-verify=true");
    if (p.certPins) parts.push("tls-cert-sha256=" + p.certPins[0]);
    if (p["client-fingerprint"]) {
      try {
        parts.push(
          "tls-profile=" + loonFingerprint(p["client-fingerprint"]),
        );
      } catch {
        ignoreField(p, "客户端指纹");
      }
    }
    if (p.alpn) parts.push('alpn="' + p.alpn.join(",") + '"');
    return parts.join(",");
  }
  if (fmt === "Quantumult X") {
    if (
      !["ss", "trojan", "vmess", "vless", "http"].includes(type)
    )
      throw Error(
        "Quantumult X 不支持协议 " + protocolLabel(type),
      );
    if (network !== "tcp" && !ws)
      throw Error("Quantumult X 不支持此传输方式：" + network);
    if (p.plugin)
      throw Error("Quantumult X 当前格式不支持 Shadowsocks 插件");
    if (p["packet-encoding"]) ignoreField(p, "packet-encoding");
    if (p.alpn && !reality) ignoreField(p, "alpn");
    if (p["client-fingerprint"]) ignoreField(p, "客户端指纹");
    check(
      ["ss", "trojan", "vmess", "vless", "http"].includes(type) &&
        !p.alterId,
      "Quantumult X 不支持此 VMess 额外 ID",
    );
    const parts = [
      (type === "ss" ? "shadowsocks" : type) + "=" + addr + ":" + port,
    ];
    if (type === "vless") parts.push("method=none");
    if (p.flow) parts.push("vless-flow=" + p.flow);
    if (reality) {
      if (!reality["public-key"]) throw Error("REALITY 缺少公钥");
      parts.push("reality-base64-pubkey=" + reality["public-key"]);
      if (reality["short-id"])
        parts.push("reality-hex-shortid=" + reality["short-id"]);
    } else {
      if (p.verifyName) parts.push("tls-verification=" + p.verifyName);
      else if (p["skip-cert-verify"]) parts.push("tls-verification=false");
      else if (tls || type === "trojan" || p.certPins)
        parts.push("tls-verification=true");
      if (p.certPins) parts.push("tls-cert-sha256=" + p.certPins[0]);
    }
    if (type === "ss" || type === "vmess") parts.push("method=" + cipher);
    if (username) parts.push("username=" + username);
    if (password || uuid) parts.push("password=" + (uuid || password));
    if (ws) {
      check(
        ["vless", "vmess"].includes(type) &&
          (!sni || sni === (host || server)),
        "Quantumult X 的 WebSocket 要求 obfs-host 与 SNI 一致",
      );
      parts.push("obfs=" + (tls ? "wss" : "ws"), "obfs-uri=" + path);
      if (host) parts.push("obfs-host=" + host);
    } else if (["vmess", "vless"].includes(type) && tls) {
      parts.push("obfs=over-tls");
      if (sni) parts.push("obfs-host=" + sni);
    } else if (tls) {
      parts.push("over-tls=true");
      if (sni) parts.push("tls-host=" + sni);
    }
    return [...parts, "tag=" + (name || "节点")].join(", ");
  }
  const rocket = fmt === "Shadowrocket";
  if (fmt !== "Surge" && !rocket)
    throw Error("不支持的客户端格式 " + fmt);
  if (type === "hysteria2") {
    const parts = [name + " = hysteria2", addr, port];
    if (rocket) {
      parts.push("auth=" + password);
      if (sni) parts.push("peer=" + sni);
      if (p.obfs) {
        parts.push("obfs=" + p.obfs);
        if (p["obfs-password"])
          parts.push("obfsParam=" + p["obfs-password"]);
      }
      if (p["skip-cert-verify"]) parts.push("allowInsecure=1");
      if (p.alpn) parts.push("alpn=" + p.alpn.join(","));
      if (p.ports) ignoreField(p, "ports");
      if (p["hop-interval"]) ignoreField(p, "hop-interval");
      if (p.up) ignoreField(p, "up");
      if (p.down) ignoreField(p, "down");
      return parts.join(",");
    }
    parts.push("password=" + password);
    if (p["skip-cert-verify"]) parts.push("skip-cert-verify=true");
    if (sni) parts.push("sni=" + sni);
    if (p.down) parts.push("download-bandwidth=" + parseInt(p.down, 10));
    if (p.up) ignoreField(p, "up");
    if (p.ports)
      parts.push('port-hopping="' + p.ports.split(",").join(";") + '"');
    if (p["hop-interval"])
      parts.push("port-hopping-interval=" + p["hop-interval"]);
    if (p.obfs) {
      check(p.obfs === "salamander", "Surge 仅支持 Salamander 混淆");
      parts.push("salamander-password=" + p["obfs-password"]);
    }
    if (p.certPins)
      parts.push("server-cert-fingerprint-sha256=" + p.certPins[0]);
    if (p.alpn) parts.push('alpn="' + p.alpn.join(",") + '"');
    if (p["client-fingerprint"]) ignoreField(p, "客户端指纹");
    return parts.join(",");
  }
  const allowed = rocket
    ? ["ss", "trojan", "vmess", "vless", "http", "socks5"]
    : ["ss", "trojan", "vmess", "vless", "http", "socks5", "anytls"];
  if (!allowed.includes(type))
    throw Error(
      "当前客户端不支持协议 " + protocolLabel(type),
    );
  if (type === "ss" && p.plugin)
    throw Error(
      (rocket ? "Shadowrocket" : "Surge") +
        " 当前格式不支持 Shadowsocks 插件",
    );
  if (p["packet-encoding"]) ignoreField(p, "packet-encoding");
  if (network === "grpc") {
    if (rocket)
      throw Error("Shadowrocket 当前格式不支持 gRPC 传输");
    check(
      ["ss", "trojan", "vmess", "vless"].includes(type),
      "Surge 的 gRPC 仅支持 SS/Trojan/VMess/VLESS",
    );
  } else if (network !== "tcp" && !ws) {
    throw Error(
      (rocket ? "Shadowrocket" : "Surge") +
        " 不支持此传输方式：" +
        network,
    );
  }
  const parts = [
    name +
      " = " +
      (type === "http" && tls
        ? "https"
        : type === "anytls"
          ? "anytls"
          : type),
    addr,
    port,
  ];
  if (type === "anytls") parts.push("password=" + password);
  if (p.flow) parts.push("flow=" + p.flow);
  if (p["skip-cert-verify"]) {
    if (rocket) parts.push("allowInsecure=1");
    parts.push("skip-cert-verify=true");
  }
  if (!rocket && p.certPins)
    parts.push("server-cert-fingerprint-sha256=" + p.certPins[0]);
  if (!rocket && p.verifyName)
    parts.push("server-cert-verify-name=" + p.verifyName);
  if (!rocket && p.ech) parts.push("ech-config=" + p.ech);
  if (!rocket && p["client-fingerprint"]) {
    try {
      parts.push(
        "client-fingerprint=" + surgeFingerprint(p["client-fingerprint"]),
      );
    } catch {
      ignoreField(p, "客户端指纹");
    }
  }
  if (rocket && p["client-fingerprint"])
    parts.push("fp=" + p["client-fingerprint"]);
  if (type === "vless") {
    parts.push((rocket ? "password=" : "username=") + uuid);
    if (tls && !(fmt === "Surge" && reality)) parts.push("tls=true");
  }
  if (type === "ss") parts.push("encrypt-method=" + cipher);
  if (type === "vmess") {
    check(
      ["auto", "aes-128-gcm", "chacha20-poly1305"].includes(cipher),
      "当前格式不支持此 VMess 加密方式 " + cipher,
    );
    parts.push("username=" + uuid, "vmess-aead=true");
    if (cipher !== "auto") parts.push("encrypt-method=" + cipher);
    if (tls && !(fmt === "Surge" && reality)) parts.push("tls=true");
  }
  if (username) parts.push("username=" + username);
  if (password && type !== "anytls") parts.push("password=" + password);
  if (sni) parts.push((rocket ? "peer=" : "sni=") + sni);
  if (ws && rocket) {
    parts.push("obfs=websocket", "obfs-uri=" + path);
    if (host) parts.push("obfs-host=" + host);
  } else if (ws) {
    parts.push("ws=true", "ws-path=" + path);
    if (host) parts.push("ws-headers=Host:" + host);
  }
  if (network === "grpc") {
    parts.push("grpc=true");
    parts.push(
      "grpc-service-name=" + p["grpc-opts"]["grpc-service-name"],
    );
    if (p.grpcMulti) parts.push("grpc-mode=multi");
    if (p.grpcAuthority) parts.push("grpc-authority=" + p.grpcAuthority);
  }
  if (reality) {
    if (!reality["public-key"]) throw Error("REALITY 缺少公钥");
    if (fmt === "Surge") {
      parts.push("reality-public-key=" + reality["public-key"]);
      if (reality["short-id"])
        parts.push("reality-short-id=" + reality["short-id"]);
      if (p.realityVerify)
        parts.push("reality-mldsa65-verify=" + p.realityVerify);
      if (p.certPins) ignoreField(p, "证书指纹", true);
      if (p.verifyName) ignoreField(p, "vcn", true);
      if (p.ech) ignoreField(p, "ech", true);
    } else {
      parts.push("pbk=" + reality["public-key"]);
      if (reality["short-id"])
        parts.push("sid=" + reality["short-id"]);
    }
  }
  if (p.alpn) {
    if (fmt === "Surge") parts.push('alpn="' + p.alpn.join(",") + '"');
    else parts.push("alpn=" + p.alpn.join(","));
  }
  if (fmt === "Surge" && type === "anytls" && tls)
    parts.push("tls=true");
  return parts.join(",");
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
const regions = [
  ["香港", /香港|港区|🇭🇰|Hong\s*Kong|\bHK(?=\d|\b)/i],
  ["日本", /日本|东京|大阪|🇯🇵|Japan|Tokyo|\bJP(?=\d|\b)/i],
  ["新加坡", /新加坡|狮城|🇸🇬|Singapore|\bSG(?=\d|\b)/i],
  ["台湾", /台湾|台灣|臺灣|台北|🇹🇼|Taiwan|\bTW(?=\d|\b)/i],
  ["美国", /美国|美國|洛杉矶|🇺🇸|United States|\bUSA?(?=\d|\b)/i],
  ["韩国", /韩国|首尔|🇰🇷|Korea|\bKR(?=\d|\b)/i],
  ["英国", /英国|伦敦|🇬🇧|London|\b(UK|GB)(?=\d|\b)/i],
  ["德国", /德国|法兰克福|🇩🇪|Germany|\bDE(?=\d|\b)/i],
  ["加拿大", /加拿大|🇨🇦|Canada|\bCA(?=\d|\b)/i],
  ["澳大利亚", /澳大利亚|澳洲|🇦🇺|Australia|\bAU(?=\d|\b)/i],
];
export function autoRegion(name) {
  return regions.find(([, rx]) => rx.test(name))?.[0];
}
function xOutbound(p) {
  const type = p.type,
    settings = { address: p.server, port: p.port },
    streamSettings = {};
  const result = { protocol: type, settings, streamSettings };
  if (type === "hysteria2") {
    result.protocol = "hysteria";
    settings.version = 2;
    streamSettings.network = "hysteria";
    streamSettings.hysteriaSettings = { version: 2, auth: p.password };
    const udp = [];
    if (p.obfs)
      udp.push({
        type: "salamander",
        settings: { password: p["obfs-password"] },
      });
    if (p.ports) {
      settings.port = Number(p.ports.split(/[,-]/)[0]);
      udp.push({
        type: "udphop",
        settings: {
          mode: "intervalRemote",
          interval: p["hop-interval"],
          remotePorts: p.ports,
        },
      });
    }
    streamSettings.finalmask = { udp };
    if (p.up || p.down) {
      if (!p.up || !p.down) throw Error("Xray Brutal 需要同时指定上下行");
      streamSettings.finalmask.quicParams = {
        congestion: "brutal",
        brutalUp: p.up,
        brutalDown: p.down,
      };
    }
  } else if (type === "vless") {
    if (p["packet-encoding"] === "packetaddr")
      throw Error("Xray 不支持指定 packetaddr");
    Object.assign(settings, { id: p.uuid, encryption: "none", flow: p.flow });
  } else if (type === "vmess") {
    if (p.alterId) throw Error("Xray 不支持旧版额外 ID");
    Object.assign(settings, { id: p.uuid, security: p.cipher });
  } else if (type === "trojan") settings.password = p.password;
  else if (type === "ss" && !p.plugin) {
    result.protocol = "shadowsocks";
    Object.assign(settings, { method: p.cipher, password: p.password });
  } else if (["socks5", "http"].includes(type)) {
    result.protocol = type === "socks5" ? "socks" : "http";
    Object.assign(settings, { user: p.username, pass: p.password });
  } else throw Error("Xray 未适配该协议或插件");
  if (p.xhttp) {
    streamSettings.network = "xhttp";
    streamSettings.xhttpSettings = p.xhttp;
  } else if (p.network === "ws") {
    streamSettings.network = "ws";
    streamSettings.wsSettings = {
      path: p["ws-opts"].path,
      host: p["ws-opts"].headers?.Host,
    };
  } else if (p.network === "grpc") {
    streamSettings.network = "grpc";
    streamSettings.grpcSettings = {
      serviceName: p["grpc-opts"]["grpc-service-name"],
      ...(p.grpcMulti ? { multiMode: true } : {}),
      ...(p.grpcAuthority ? { authority: p.grpcAuthority } : {}),
    };
  }
  const reality = p["reality-opts"];
  if (p.tls || type === "trojan" || type === "hysteria2") {
    const tls = {
      serverName: p.servername || p.sni || p.server,
      fingerprint: p["client-fingerprint"],
    };
    if (reality) {
      if (p.alpn) throw Error("Reality 不接受自定义 ALPN");
      streamSettings.security = "reality";
      streamSettings.realitySettings = {
        ...tls,
        publicKey: reality["public-key"],
        shortId: reality["short-id"],
        spiderX: p.spiderX,
        mldsa65Verify: p.mldsa65Verify,
      };
    } else {
      streamSettings.security = "tls";
      streamSettings.tlsSettings = {
        ...tls,
        alpn: p.alpn,
        ...(p.certPins
          ? { pinnedPeerCertSha256: p.certPins.join(",") }
          : {}),
        ...(p.verifyName ? { verifyPeerCertByName: p.verifyName } : {}),
        ...(p.ech ? { echConfigList: p.ech } : {}),
      };
    }
  }
  return result;
}
function xConfig(pairs, groups, rules, test, final) {
  // Xray selectors are prefixes. Include the delimiter to isolate node 1 from 10.
  const tags = new Map(
    pairs.map(({ p }, i) => [p.name, "线路" + i + "·" + p.name]),
  );
  const domains = new Set(proxyDomainNames(pairs));
  const outbounds = pairs.map(({ p, x }) => ({
    ...x, tag: tags.get(p.name),
    ...(domains.has(p.server.toLowerCase().replace(/\.$/, "")) && {
      streamSettings: { ...x.streamSettings, sockopt: { ...x.streamSettings?.sockopt, domainStrategy: "UseIP" } },
    }),
  }));
  outbounds.push(
    { protocol: "freedom", tag: "DIRECT" },
    { protocol: "blackhole", tag: "REJECT" },
  );
  const balancers = [];
  for (const g of groups) {
    if (g.name === "手动选择" || g.name === "节点选择") continue;
    const selector = g.members
      .filter((k) => tags.has(k))
      .map((k) => tags.get(k));
    if (!selector.length) continue;
    balancers.push({
      tag: g.name,
      selector,
      strategy: { type: "leastPing" },
      fallbackTag: selector[0],
    });
  }
  function dest(to) {
    if (tags.has(to)) return { outboundTag: tags.get(to) };
    if (["DIRECT", "REJECT"].includes(to)) return { outboundTag: to };
    if (!test)
      return {
        outboundTag:
          tags.get(
            groups.find((g) => g.name === to)?.members.find((n) => tags.has(n)),
          ) || outbounds[0].tag,
      };
    return { balancerTag: to === "节点选择" ? "自动选择" : to };
  }
  const routing = {
    balancers: test ? balancers : [],
    rules: rules.map(([k, d, to]) => ({
      type: "field",
      ...(k.startsWith("IP-")
        ? { ip: [d] }
        : {
            domain: [
              {
                DOMAIN: "full:",
                "DOMAIN-SUFFIX": "domain:",
                "DOMAIN-KEYWORD": "keyword:",
              }[k] + d,
            ],
          }),
      ...dest(to),
    })),
  };
  routing.rules.push({
    type: "field",
    network: "tcp,udp",
    ...dest(final),
  });
  return {
    outbounds,
    routing,
    ...(test
      ? {
          observatory: {
            subjectSelector: ["线路"],
            probeURL: testURL,
            probeInterval: "10m",
            enableConcurrency: true,
          },
        }
      : {}),
  };
}

function isNotice(name) {
  if (/^[\s\p{P}\p{S}\uFE0F]*官[网網](?:地址|入口)?(?:\s|$)/u.test(name)) return true;
  const text = name.normalize("NFKC").replace(/[\s\u200b-\u200d\ufeff]/gu, "");
  return /^(?:[\p{P}\p{S}\uFE0F])*(?:官网(?:地址|入口)?[:：丨|→]|官網[:：丨|→]|剩余流量|流量剩余|距离下次重置|套餐到期|到期时间|订阅到期|购买套餐|续费地址|客服群[:：]|官方频道[:：]|https?:\/\/|t\.me\/)/iu.test(
    text,
  );
}

export function selectNodes(state, sub, inspectTLS = true) {
  const scoped = new Set(sub.ids || []),
    seen = new Set();
  const candidates = state.nodes.filter((n) => {
    if (
      !n.url ||
      state.sources.some((a) => a.name === n.src && !a.enabled)
    )
      return false;
    if (sub.ids ? !scoped.has(n.uid) : sub.src !== "全部" && sub.src !== n.src)
      return false;
    if (sub.filterAds !== false && isNotice(n.name)) return true;
    const key = n.url.split("#")[0];
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const flagged = new Set();
  let ads = 0,
    strict = 0;
  const nodes = candidates.filter((n) => {
    if (sub.filterAds !== false && isNotice(n.name)) {
      ads++;
      return false;
    }
    if (!inspectTLS && !sub.strictTLS) return true;
    try {
      if (canonicalParams(parseNode(n.url)).insecure === "1") {
        if (sub.strictTLS) {
          strict++;
          return false;
        }
        flagged.add(n);
      }
    } catch {
      /* Raw exports also accept opaque URI schemes. */
    }
    return true;
  });
  return { candidates, nodes, flagged, ads, strict };
}

export function resolveRules(state, sub, fmt, profile = clientPolicy(sub, fmt)) {
  if (profile.preset === "empty") return [];
  let catalog = builtinCatalogs.get(fmt);
  if (sub.external?.length && (state.catalog?.length || state.custom?.length)) {
    catalog = new Map(catalog);
    for (const rule of [...(state.catalog || []), ...(state.custom || [])]) {
      if (rule.fmt === fmt && !catalog.has(rule.id)) catalog.set(rule.id, rule);
    }
  }
  const bindings = (sub.external || []).filter((binding) => catalog?.has(binding.id));
  if (profile.preset === "legacy") {
    const effective = bindings.length || subscriptionTemplate(sub, fmt) !== "智能分流"
      ? bindings : builtinBindings.get(fmt) ?? [];
    return effective.map((binding) => ({ rule: catalog.get(binding.id), binding }));
  }
  const defaults = profile.preset === stablePolicy ? builtinBindings.get(fmt) ?? [] : [];
  let effective = bindings;
  if (defaults.length) {
    // A saved stock template can also contain custom rules. Keep those rules and
    // edited targets ahead of the current defaults.
    const builtinTargets = new Map(defaults.map(({ id, target }) => [id, target]));
    const builtinBindings = bindings.filter(entry => builtinTargets.has(entry.id));
    if (builtinBindings.length === defaults.length && builtinBindings.every((entry, i) => entry.id === defaults[i].id))
      effective = bindings.filter(entry => (entry.target || entry.policy) !== builtinTargets.get(entry.id));
  }
  const result = effective.map(binding => ({ rule: catalog.get(binding.id), binding }));
  if (profile.preset === stablePolicy) {
    for (const service of policyServices) {
      const target = profile.targets[service.id] ?? service.target;
      result.push({ rule: { id: "stable-" + service.id, name: service.label, service },
        binding: { target, policy: target } });
    }
  }
  return result;
}

export function format(state, sub, fmt, { preview = false, mirror, useParser = false, publicMirror } = {}) {
  check(supported.includes(fmt), "format");
  const { candidates, nodes, flagged, ads, strict } = selectNodes(state, sub);
  check(candidates.length, "empty");
  const warnings = [];
  if (ads)
    warnings.push(
      "按名称过滤 " + ads + " 条机场公告或广告，可在订阅设置中关闭",
    );
  if (strict) warnings.push("严格模式排除 " + strict + " 个跳过证书验证的节点");
  if (!nodes.length) throw Object.assign(Error("empty"), { warnings });
  const warnTLS = (count) => {
    if (count)
      warnings.unshift(
        count +
          " 个来源节点设置了跳过证书验证。" +
          (fmt === "Xray"
            ? "新版 Xray 已移除此选项，仍验证证书，自签名节点可能无法连接"
            : "仅使用可信来源，跳过验证可能遭遇中间人攻击"),
      );
  };
  if (["URI", "Base64"].includes(fmt)) {
    warnTLS(flagged.size);
    const raw = nodes.map((n) => n.url).join("\n");
    return {
      body: fmt === "URI" ? raw : b64(bytes(raw)),
      skipped: ads + strict,
      exported: nodes.length,
      warnings,
      ignored: [],
    };
  }
  const clash = ["Mihomo / Clash", "Stash"].includes(fmt),
    sb = fmt === "sing-box",
    xr = fmt === "Xray",
    qx = fmt === "Quantumult X";
  const main = "节点选择",
    manual = "手动选择",
    auto = "自动选择",
    failover = "故障转移";
  const profile = clientPolicy(sub, fmt);
  const compact = profile.preset !== "legacy" || profile.mode === "priority";
  const test = profile.mode === "latency" || profile.mode === "priority";
  const priority = profile.mode === "priority";
  const final = builtinTargets[profile.final];
  const pairs = [],
    used = new Set([
      main,
      manual,
      auto,
      "故障转移",
      ...regions.map(([r]) => r + "自动"),
      "DIRECT",
      "REJECT",
      "direct",
      "block",
      ...Object.values(names),
    ]);
  const ignoredMap = new Map();
  for (const n of nodes) {
    try {
      const p = parsed(n, fmt),
        base = p.name;
      for (let j = 2; used.has(p.name); j++) p.name = base + " " + j;
      if (fmt === "Stash" && p.type === "hysteria2") {
        if (p.password !== undefined) {
          p.auth = p.password;
          delete p.password;
        }
        if (p.up) {
          p["up-speed"] = parseInt(p.up, 10);
          delete p.up;
        }
        if (p.down) {
          p["down-speed"] = parseInt(p.down, 10);
          delete p.down;
        }
      }
      const x = xr ? xOutbound(p) : undefined;
      if (!clash && !sb && !xr) ini(p, fmt);
      if (fmt === "Stash" && p["reality-opts"] && p.tls === true)
        delete p.tls;
      if (p.hybridHint && warnings.length < 8)
        warnings.push(
          n.name.slice(0, 50) +
            "：此核心不提供 Mihomo 的混合密钥交换开关，请核对客户端支持",
        );
      for (const item of p.ignored || []) {
        const key = (item.security ? "security:" : "optional:") + item.field;
        const prev = ignoredMap.get(key);
        if (prev) prev.count++;
        else ignoredMap.set(key, { ...item, count: 1 });
      }
      pairs.push({ n, p, x });
      used.add(p.name);
    } catch (err) {
      if (warnings.length < 8)
        warnings.push(
          n.name.slice(0, 50) +
            "：" +
            (err.message && err.message !== "invalid"
              ? err.message
              : "缺少节点运行所需参数"),
        );
    }
  }
  const ignored = [...ignoredMap.values()].sort((a, b) =>
    a.field.localeCompare(b.field),
  );
  const securityIgnored = ignored.filter((x) => x.security);
  const optionalIgnored = ignored.filter((x) => !x.security);
  const label = (x) => x.field + (x.count > 1 ? "×" + x.count : "");
  if (securityIgnored.length)
    warnings.push(
      "已忽略安全相关字段：" +
        securityIgnored.map(label).join("、") +
        "；未放宽证书验证，请确认客户端系统信任或改用支持这些字段的格式",
    );
  if (optionalIgnored.length)
    warnings.push(
      "已忽略当前客户端不支持的字段：" +
        optionalIgnored.map(label).join("、"),
    );
  if (!pairs.length) {
    const e = Error("empty");
    e.warnings = warnings;
    throw e;
  }
  const pool = pairs.map((x) => x.p.name);
  const options = test ? [priority ? failover : auto, manual] : [manual];
  const directGroup = compact && (!test || qx);
  const groups = directGroup ? [
    { name: main, members: pool, auto: test && !priority, failover: priority },
  ] : [
    { name: main, members: compact ? options : [...options, ...pool] },
    { name: manual, members: pool },
  ];
  if (!directGroup && test) groups.push(priority
    ? { name: failover, members: pool, failover: true }
    : { name: auto, members: pool, auto: true });

  if (!compact && test && (clash || sb || xr)) {
    const extra = [{ name: failover, members: pool, failover: true }];
    for (const [r] of regions) {
      const members = pool.filter((n) => autoRegion(n) === r);
      if (members.length) extra.push({ name: r + "自动", members, auto: true });
    }
    groups.push(...extra);
    options.push(...extra.map((g) => g.name));
    groups[0].members = [...options, clash ? "DIRECT" : "direct", ...pool];
  }
  const rules = [], remote = {}, singSets = [], iniSets = [];
  const mirrorBase = !xr && profile.preset === stablePolicy ? ruleMirror(state.distribution, mirror, publicMirror) : "";
  const parser = useParser ? resourceParser(state.distribution, fmt) : "";
  const resolvedRules = resolveRules(state, sub, fmt, profile);
  // These clients can match local rules before subscriptions. Keep the existing
  // local domains when a profile already binds a custom remote resource.
  const keepExistingLocalDomains = (qx || fmt === "Loon") &&
    resolvedRules.some(({ rule }) => rule.content?.startsWith("https://"));
  const routeSummary = preview ? [] : undefined;
  const chosenTargets = new Map();
  function resolveTarget(target) {
    if (Object.hasOwn(builtinTargets, target)) return builtinTargets[target];
    if (chosenTargets.has(target)) return chosenTargets.get(target);
    if (target.startsWith("auto:")) {
      const label = target.slice(5);
      const g = groups.find((g) => g.name === label && (g.auto || g.failover));
      if (g) return label;
      const available = label === failover ? pool : pool.filter(n => autoRegion(n) + "自动" === label);
      check(available.length, "target");
      if (!test) return available[0];
      check(compact && (label !== failover || clash || fmt === "Surge" || fmt === "Loon" || qx), "target");
      groups.push({ name: label, members: available, auto: label !== failover, failover: label === failover });
      return label;
    }
    const match = (state.subs || []).find((t) => "c:" + t.id === target);
    const members = pairs
      .filter(({ n, p }) =>
        target === "n:" + n.uid ||
        target === "g:来源 · " + n.src ||
        target.toLowerCase() === "g:协议 · " + p.type ||
        (target.startsWith("g:地区 · ") && n.name.includes(target.split(" ").pop())) ||
        (target.startsWith("region:") && autoRegion(p.name) === target.slice(7)) ||
        match?.ids?.includes(n.uid))
      .map((x) => x.p.name);
    check(members.length, "target");
    if (members.length === 1) return members[0];
    let to = "自定义组 " + groups.length;
    while (used.has(to)) to += "组";
    used.add(to);
    groups.push({ name: to, members });
    if (compact) chosenTargets.set(target, to);
    return to;
  }
  function serviceSelector(name, follow) {
    let tag = name;
    for (let suffix = 2; used.has(tag); suffix++) tag = name + " " + suffix;
    used.add(tag);
    const nativeClash = fmt === "Mihomo / Clash";
    groups.push({ name: tag, members: nativeClash ? [follow, "DIRECT"] : [follow, ...pool, "direct"], allProxies: nativeClash });
    return tag;
  }
  function addDomainRules(domains, to) {
    if (!domains.length) return;
    if (sb) rules.push(["DOMAIN-SUFFIX", domains, to]);
    else for (const host of domains) rules.push(["DOMAIN-SUFFIX", host, to]);
  }
  const mapQX = (target) => ["DIRECT", "REJECT"].includes(target) ? target.toLowerCase() : target;
  function addRemote(url, to, kind, stable = false) {
    if (xr) throw Error("Xray 需要内嵌规则");
    check(!/[,\s]/.test(url.href), "format");
    const tag = "set" + (Object.keys(remote).length + singSets.length + iniSets.length);
    if (clash) {
      remote[tag] = {
        type: "http",
        behavior: stable ? "classical" : kind.includes("domain") ? "domain" : "classical",
        format: url.pathname.endsWith(".list") ? "text" : "yaml",
        url: url.href,
        path: "./rules/" + tag + ".yaml",
        interval: 86400,
      };
      rules.push(["RULE-SET", tag, to]);
    } else if (sb) {
      singSets.push({
        type: "remote", tag, format: url.pathname.endsWith(".srs") ? "binary" : "source",
        url: url.href, http_client: { detour: "direct" }, update_interval: "1d",
      });
      rules.push(["RULE-SET", tag, to]);
    } else if (qx) {
      iniSets.push(url.href + ", tag=" + tag + ", force-policy=" + mapQX(to) +
        (parser && !stable ? ", opt-parser=true" : "") + ", enabled=true");
    } else if (fmt === "Loon") {
      iniSets.push(url.href + ", policy=" + to + ", tag=" + tag + ", enabled=true");
    } else {
      rules.push(["RULE-SET", url.href, to]);
    }
  }
  if (profile.preset === stablePolicy) {
    rules.push(["DOMAIN-SUFFIX", "local", "DIRECT"], ["DOMAIN", "localhost", "DIRECT"]);
    const localAddressRuleOptions = clash || ["Surge", "Loon", "Shadowrocket"].includes(fmt)
      ? ["no-resolve"] : [];
    for (const cidr of ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"])
      rules.push(["IP-CIDR", cidr, "DIRECT", ...localAddressRuleOptions]);
  }
  for (const { rule: x, binding: e } of resolvedRules) {
    const target = e.target || e.policy;
    let to;
    try {
      to = resolveTarget(target);
    } catch (error) {
      if (!x.service || error.message !== "target") throw error;
      to = main;
      warnings.push(x.service.label + " 的自定义出口暂不可用，暂用节点选择");
    }
    if (!compact && to === main && x.id === "smart-" + fmt + "-" + x.group &&
      Object.hasOwn(names, x.group) && !groups.some((g) => g.name === names[x.group])) {
      to = names[x.group];
      used.add(to);
      groups.push({ name: to, members: [main, ...options, ...pool] });
    }
    if (x.service) {
      const parent = (sb || fmt === "Mihomo / Clash") ? detailedPolicyParents[x.service.id] : undefined;
      const parentOverride = Object.hasOwn(profile.targets, x.service.id);
      if (parent && !parentOverride) to = serviceSelector(parent.tag, to);
      routeSummary?.push({ name: x.name, target: to });
      const children = childPolicyServices(fmt, x.service.id);
      const childDomains = new Set(children.flatMap(child => child.domains));
      for (const child of children) {
        const override = profile.targets[child.id];
        let destination = to;
        if (override) {
          try {
            destination = resolveTarget(override);
          } catch (error) {
            if (error.message !== "target") throw error;
            warnings.push(child.label + " 的自定义出口暂不可用，暂用上级策略");
          }
        } else if (!parentOverride) {
          destination = serviceSelector(child.label, to);
        }
        routeSummary?.push({ name: child.label, target: destination });
        addDomainRules(child.domains, destination);
      }
      const domains = parent ? detailedPolicyDomains.get(x.service.id)
        : keepExistingLocalDomains ? x.service.seed : defaultPolicyDomains.get(x.service.id);
      addDomainRules(children.length ? domains.filter(domain => !childDomains.has(domain)) : domains, to);
      if (mirrorBase) {
        const suffix = clash ? ".yaml" : sb ? ".json" : qx ? ".qx.list" : ".list";
        addRemote(new URL(x.service.id + suffix, mirrorBase), to, "", true);
      }
      continue;
    }
    routeSummary?.push({ name: x.name, target: to });
    if (x.content.startsWith("https://")) {
      addRemote(sourceURL(x.content), to, x.kind);
    } else
      for (const [k, d] of clauses(x).filter(safeClause))
        rules.push([k, d, to]);
  }
  warnTLS(pairs.filter(({ n }) => flagged.has(n)).length);
  const exported = pairs.length,
    skipped = candidates.length - exported;
  const summary = preview ? {
    strategy: { preset: profile.preset, mode: profile.mode, final, routes: routeSummary },
  } : {};
  const dnsPolicies = nodeDNSPolicies(state.sources, pairs);
  const domesticDNSDomains = [...new Set(rules.filter(([kind, , to]) => kind === "DOMAIN-SUFFIX" && to === "DIRECT")
    .flatMap(([, domain]) => domain))];
  if (xr)
    return {
      exported,
      skipped,
      warnings,
      ignored,
      ...summary,
      body: JSON.stringify({ dns: xrayDNS(dnsPolicies), ...xConfig(pairs, groups, rules, test, final) }, null, 2),
    };
  if (fmt === "Stash" && domesticDNSDomains.length)
    rules.unshift(...defaultNodeDNS.map(url => ["IP-CIDR", new URL(url).hostname + "/32", "DIRECT", "no-resolve"]));
  if (clash)
    return {
      exported,
      skipped,
      warnings,
      ignored,
      ...summary,
      body:
        Object.entries({
          ...(fmt === "Mihomo / Clash"
            ? {
                "mixed-port": 7890,
                "allow-lan": false,
                mode: "rule",
                "log-level": "info",
              }
            : {}),
          dns: clashDNS(fmt, dnsPolicies, domesticDNSDomains, main),
          proxies: pairs.map((x) => x.p),
          "proxy-groups": groups.map((g) => ({
            name: g.name,
            type: g.failover ? "fallback" : g.auto ? "url-test" : "select",
            proxies: g.members,
            ...(g.allProxies ? { "include-all-proxies": true, "default-selected": g.members[0] } : {}),
            ...(g.failover
              ? { url: testURL, interval: 600, lazy: true }
              : g.auto
                ? { url: testURL, interval: 600, tolerance: 80, lazy: true }
                : {}),
          })),
          "rule-providers": remote,
          rules: [...rules.map((r) => r.join(",")), "MATCH," + final],
        })
          .map(([key, value]) => key + ": " + JSON.stringify(value))
          .join("\n") + "\n",
    };
  if (sb) {
    // An explicit domain_resolver targets one transport. Loopback feeds its queries
    // back into the native DNS rule engine, where the secondary DoH can take over.
    const loopbackPort = 32000 + (Number.parseInt(sub.id?.slice(0, 8) || "0", 16) || 0) % 10000;
    return {
      exported,
      skipped,
      warnings,
      ignored,
      ...summary,
      body: JSON.stringify(
        {
          dns: singDNS(dnsPolicies, proxyDomainNames(pairs), domesticDNSDomains, main, loopbackPort),
          inbounds: [
            { type: "tun", tag: "tun-in", address: ["172.31.255.1/30", "fdfe:dcba:9876::1/126"], auto_route: true },
            { type: "direct", tag: "node-dns-in", listen: "127.0.0.1", listen_port: loopbackPort, network: "udp" },
          ],
          outbounds: [
            ...groups.map((g) => ({
              type: g.auto || g.failover ? "urltest" : "selector",
              tag: g.name,
              outbounds: g.members,
              ...(g.auto || g.failover
                ? {
                    url: testURL,
                    interval: "10m",
                    tolerance: g.failover ? 60000 : 80,
                  }
                : compact ? { default: g.members[0] } : {}),
            })),
            { type: "direct", tag: "direct" },
            ...pairs.map((x) => sing(x.p)),
          ],
          route: {
            // Reject is an action in sing-box rather than an outbound tag.
            final: final === "DIRECT" ? "direct" : main,
            auto_detect_interface: true,
            default_domain_resolver: "resolved-nodes",
            rule_set: singSets,
            rules: [
              { inbound: "node-dns-in", action: "hijack-dns" },
              { inbound: "tun-in", port: 53, action: "hijack-dns" },
              ...rules.map(([k, d, to]) => ({
                [{ "IP-CIDR6": "ip_cidr" }[k] ||
                  k.toLowerCase().replace("-", "_")]: Array.isArray(d) ? d : [d],
                ...(to === "REJECT"
                  ? { action: "reject" }
                  : { action: "route", outbound: to === "DIRECT" ? "direct" : to }),
              })),
              ...(final === "REJECT" ? [{ action: "reject" }] : []),
            ],
          },
        },
        null,
        2,
      ),
    };
  }
  const lines = pairs.map(({ n, p }) => fmt === "Loon" ? appendLoonDNS(ini(p, fmt), n, p, dnsPolicies) : ini(p, fmt)),
    mapTarget = (x) => qx ? mapQX(x) : x;
  const ruleType = (k) => qx ? k === "IP-CIDR6" ? "ip6-cidr" : k.replace("DOMAIN", "host").toLowerCase() : k;
  const filters = rules.map(([k, d, t, ...options]) =>
    [ruleType(k), d, mapTarget(t), ...options].join(","),
  );
  const policies = groups.map((g) => {
    const list = g.members.join(", ");
    if (qx) {
      if (g.failover) return "available=" + g.name + ", " + list;
      return g.auto
        ? "url-latency-benchmark=" +
            g.name +
            ", " +
            list +
            ", check-interval=600, tolerance=80"
        : "static=" + g.name + ", " + list;
    }
    if (g.failover)
      return g.name + " = fallback, " + list + (fmt === "Loon" ? ", url=" + testURL : "") + ", interval=600";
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
    exported,
    skipped,
    warnings,
    ignored,
    ...summary,
    body: [
      ...(qx && parser ? ["[general]", parserFields[fmt] + " = " + parser] : []),
      ...inetDNS(fmt, dnsPolicies, qx ? undefined : parser),
      qx ? "[server_local]" : "[Proxy]",
      ...lines,
      qx ? "[policy]" : "[Proxy Group]",
      ...policies,
      qx ? "[filter_local]" : "[Rule]",
      ...filters,
      (qx ? "final," : "FINAL,") + mapTarget(final),
      ...(iniSets.length ? [qx ? "[filter_remote]" : "[Remote Rule]", ...iniSets] : []),
    ].join("\n"),
  };
}
