// One codec shared by the browser editor, import pipeline and native exporters.
const bad = (message) => {
  throw Error(message);
};
const safe = (s) => {
  if (typeof s !== "string" || /[\u0000-\u001f\u007f]/.test(s))
    bad("字段包含控制字符");
  return s;
};
const unescapePart = (v) => {
  try {
    return safe(decodeURIComponent(v));
  } catch {
    bad("百分号编码或 UTF-8 无效");
  }
};
const enc = encodeURIComponent;
function base64(s, url = true) {
  const bytes = new TextEncoder().encode(s);
  const v = btoa(String.fromCharCode(...bytes));
  return url
    ? v.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")
    : v;
}
function unbase(s) {
  try {
    if (!/^[\w+/-]*={0,2}$/.test(s)) throw Error();
    return new TextDecoder("utf8", { fatal: true }).decode(
      Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (x) =>
        x.charCodeAt(0),
      ),
    );
  } catch {
    bad("Base64 或 UTF-8 无效");
  }
}
const split = (s, sep) => {
  const i = s.indexOf(sep);
  return i < 0 ? [s, ""] : [s.slice(0, i), s.slice(i + sep.length)];
};
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const protocols =
  "vless vmess trojan ss ssr hy2 hysteria2 hysteria tuic socks socks5 http https wireguard anytls".split(
    " ",
  );
function verify(n) {
  const { scheme, host, port, user, password, params } = n;
  if (!protocols.includes(scheme)) bad("不支持的协议");
  for (const v of [host, port, user, password, n.name]) safe(v);
  if (
    !host ||
    host.length > 253 ||
    !(
      /^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)*[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.?$/i.test(
        host,
      ) ||
      (/^[\da-f:.]+$/i.test(host) && host.includes(":"))
    )
  )
    bad("服务器地址无效");
  try {
    const h = new URL("https://" + bracket(host)).hostname;
    if (/^[0-9.]+$/.test(h) && h !== host) throw Error();
  } catch {
    bad("服务器地址无效");
  }
  const ports = ["hy2", "hysteria2"].includes(scheme)
    ? port.split(",")
    : [port];
  for (const item of ports) {
    const pieces = ["hy2", "hysteria2"].includes(scheme)
      ? item.split("-")
      : [item];
    if (
      pieces.length > 2 ||
      pieces.some((p) => !/^\d{1,5}$/.test(p) || +p < 1 || +p > 65535) ||
      +pieces[0] > +pieces[1]
    )
      bad("端口必须在 1–65535 之间");
  }
  if (["vless", "vmess", "tuic"].includes(scheme) && !uuid.test(user))
    bad("请填写标准 UUID");
  if (
    ["ss", "ssr", "tuic", "trojan", "anytls", "wireguard"].includes(scheme) &&
    !password
  )
    bad("缺少密码或密钥");
  if (["ss", "ssr"].includes(scheme) && !user) bad("缺少加密方式");
  if (scheme === "ss" && !/^[a-z\d_-]+$/i.test(user)) bad("加密方式无效");
  if (
    scheme === "ssr" &&
    (!/^[a-z0-9_-]+$/i.test(user) ||
      params.some(
        ([k, v]) =>
          k === "remarks" ||
          (["obfs", "protocol"].includes(k)
            ? !/^[a-z0-9_-]+$/i.test(v)
            : !["group", "obfsparam", "protoparam"].includes(k) &&
              /[&?#]/.test(v)),
      ))
  )
    bad("SSR 参数格式无效");
  if (
    ["http", "https", "socks", "socks5"].includes(scheme) &&
    !user &&
    password
  )
    bad("缺少用户名");
  if (n.name.length > 250) bad("节点名过长");
  const keys = new Set();
  if (params.length > 100) bad("参数数量超过 100");
  for (const [key, v] of params) {
    if (
      !/^[\w.-]{1,80}$/.test(key) ||
      ["__proto__", "constructor", "prototype"].includes(key) ||
      keys.has(key)
    )
      bad("参数名无效或重复");
    keys.add(key);
    safe(v);
  }
  const q = canonicalParams(n);
  if (q.security === "reality" && !/^[a-zA-Z0-9_-]{43}=?$/.test(q.pbk || ""))
    bad("Reality 公钥需要 32 字节的 Base64URL");

  if (q.sid && !/^(?:[\da-f]{2}){1,8}$/i.test(q.sid))
    bad("Reality 短 ID 格式无效");
  if (q.aid && !/^\d+$/.test(q.aid)) bad("额外 ID 必须是非负整数");
  if (q.obfs === "salamander" && !q["obfs-password"]) bad("缺少混淆密码");
  if (q.pcs) {
    const list = q.pcs.split(",").map((x) => x.trim().replaceAll(":", ""));
    if (!list.length || list.some((x) => !/^[a-f0-9]{64}$/i.test(x)))
      bad("证书指纹格式无效");
  }
  if (n.style === "ssr" && (!q.protocol || !q.obfs))
    bad("缺少 SSR 协议或混淆方式");
  return n;
}
const bracket = (h) => (h.includes(":") ? "[" + h + "]" : h);

// Keep original spellings in the editor. Normalize only for validation/export.
export function canonicalParams(n) {
  const q = Object.create(null),
    hy = ["hy2", "hysteria2"].includes(n.scheme);
  const aliases = new Map();
  for (const group of [
    "sni servername server_name serverName peer",
    "fp client-fingerprint client_fingerprint",
    "pbk public-key public_key publicKey",
    "sid short-id short_id shortId",
    "spx spiderX spider_x",
    "pqv mldsa65Verify",
    "serviceName grpc-service-name service_name service-name",
    "packetEncoding packet-encoding packet_encoding",
    "insecure allowInsecure allow_insecure skip-cert-verify skip_cert_verify",
    "congestion_control congestion-controller congestion-control",
    "udp_relay_mode udp-relay-mode",
    "pcs certSha cert-sha cert_sha pinSHA256 pin-sha256 pin_sha256",
    "vcn verifyPeerCertByName verify_peer_cert_by_name",
    "ech echConfigList ech_config_list",
    "quicSecurity quic_security quic-security",
    "quicKey key quic_key",
    "headerType header_type header-type",
    "authority grpcAuthority grpc_authority",
    ...(hy
      ? [
          "ports mport server_ports",
          "hopInterval hop-interval hop_interval",
          "obfs-password obfs_password obfsPassword",
          "up upmbps up_mbps",
          "down downmbps down_mbps",
        ]
      : []),
  ]) {
    const [k, ...rest] = group.split(" ");
    for (const a of rest) aliases.set(a, k);
  }
  for (let [key, v] of n.params) {
    const k = aliases.get(key) || key;
    if (!v) continue;
    if (k === "insecure")
      v = v
        .toLowerCase()
        .replace(/^true$/, "1")
        .replace(/^false$/, "0");
    if (hy && k === "ports") v = v.replaceAll(":", "-");
    if (hy && k === "hopInterval") {
      const m = /^(\d+)(s|m|h)?$/.exec(v);
      if (!m) bad("跳跃间隔请用秒、分或小时");
      v = String(+m[1] * ({ m: 60, h: 3600 }[m[2]] || 1));
      if (+v < 5 || +v > 86400) bad("跳跃间隔应为 5–86400 秒");
    }
    if (q[k] !== undefined && q[k] !== v) bad("同义参数冲突 " + k);
    q[k] = v;
  }
  if (hy) {
    const range = /[,-]/.test(n.port) ? n.port : "";
    if (q.ports && range && q.ports !== range) bad("端口跳跃范围冲突");
    if (range) q.ports = range;
    if (q.ports) {
      const parts = q.ports.split(",");
      if (parts.length > 256) bad("端口段过多");
      const intervals = parts
        .map((item) => {
          if (!/^\d{1,5}(-\d{1,5})?$/.test(item)) bad("跳跃端口格式错误");
          const [a, b = a] = item.split("-").map(Number);
          if (a < 1 || b > 65535 || a > b) bad("跳跃端口范围错误");
          return [a, b];
        })
        .sort((a, b) => a[0] - b[0]);
      if (intervals.some(([a], i) => i && a <= intervals[i - 1][1]))
        bad("跳跃端口重复或重叠");
      if (intervals.length === 1 && intervals[0][0] === intervals[0][1])
        bad("跳跃需要至少两个端口");
    } else if (q.hopInterval) bad("请先填写跳跃端口范围");
  }
  return q;
}
export function parseNode(input) {
  const original = safe(input.trim());
  if (original.length > 16000) bad("节点链接过长");
  const [scheme0, rest] = split(original, "://"),
    scheme = scheme0.toLowerCase();
  const [body, frag] = split(rest, "#");
  if (!body || /\s/.test(body) || body.includes("\\"))
    bad("链接格式错误，请检查空格和协议");
  const n = {
    scheme,
    original,
    style: "uri",
    host: "",
    port: "",
    user: "",
    password: "",
    name: unescapePart(frag),
    params: [],
  };
  if (scheme === "vmess" && !body.includes("@")) {
    let v;
    try {
      v = JSON.parse(unbase(body));
    } catch {
      bad("VMess 配置不是有效的 Base64 JSON");
    }
    if (!v || Array.isArray(v) || typeof v !== "object") bad("VMess 配置无效");
    n.style = "vmess";
    n.host = String(v.add ?? "").replace(/^\[(.+)\]$/, "$1");
    n.port = String(v.port ?? "");
    n.user = v.id;
    n.name = n.name || v.ps || "";
    n.types = { port: typeof v.port };
    for (const [key, val] of Object.entries(v)) {
      if (["add", "port", "id", "ps"].includes(key)) continue;
      if (!["string", "boolean", "number"].includes(typeof val))
        bad("VMess 不支持嵌套字段");
      n.params.push([key, String(val)]);
      n.types[key] = typeof val;
    }
  } else if (scheme === "ssr") {
    n.style = "ssr";
    const [server, query] = split(unbase(body), "/?");
    const parts = server.split(":");
    if (parts.length < 6) bad("SSR 字段不足");
    const [port, protocol, cipher, obfs, secret] = parts.splice(-5);
    Object.assign(n, {
      host: parts.join(":"),
      port,
      user: cipher,
      password: unbase(secret),
      params: [
        ["protocol", protocol],
        ["obfs", obfs],
      ],
    });
    for (const part of query.split("&").filter(Boolean)) {
      const [key, value] = split(part, "=");
      if (key === "remarks") n.name = unbase(value);
      else
        n.params.push([
          key,
          ["group", "obfsparam", "protoparam"].includes(key)
            ? unbase(value)
            : value,
        ]);
    }
  } else {
    let [main, query] = split(body, "?");
    if (scheme === "ss" && !main.includes("@")) {
      main = unbase(main.replace(/\/$/, ""));
      n.style = "legacy";
    }
    const at = main.lastIndexOf("@");
    let auth = at < 0 ? "" : main.slice(0, at);
    if (auth.includes("@") && n.style !== "legacy")
      bad("凭据中的 @ 需要编码为 %40");
    const addr = main.slice(at + 1);
    const m = addr.match(
      /^(?:\[([a-f0-9:.]+)\]|([^:/@?#]+))(?::([0-9,-]+))?(\/?)$/i,
    );
    if (!m) bad("检查地址、端口及 IPv6 方括号");
    n.host = m[1] || m[2];
    n.slash = m[4];
    n.port =
      m[3] ||
      { http: "80", https: "443", hy2: "443", hysteria2: "443" }[scheme] ||
      "";
    n.implicit = !m[3];
    if (scheme === "ss") {
      if (!auth.includes(":")) {
        auth = unbase(unescapePart(auth));
        n.style = "sip002";
      }
      [n.user, n.password] = split(auth, ":").map((v) =>
        n.style === "uri" ? unescapePart(v) : v,
      );
    } else if (["http", "https", "socks", "socks5", "tuic"].includes(scheme)) {
      [n.user, n.password] = split(auth, ":").map(unescapePart);
    } else if (["vless", "vmess"].includes(scheme)) n.user = unescapePart(auth);
    else n.password = unescapePart(auth);
    for (const item of query.split("&").filter(Boolean))
      n.params.push(split(item, "=").map(unescapePart));
  }
  verify(n);
  n.signature = signature(n);
  return n;
}
function signature(n) {
  return JSON.stringify([
    n.scheme,
    n.host,
    n.port,
    n.user,
    n.password,
    [...n.params].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  ]);
}
export function nodeKey(url) {
  try {
    return signature(parseNode(url));
  } catch {
    return url.split("#")[0];
  }
}
export function encodeNode(n) {
  verify(n);
  const { scheme, host, port, user, password, params, name } = n;
  const suffix = name ? "#" + enc(name) : "";
  if (n.signature === signature(n) && n.original) {
    const initial = parseNode(n.original);
    if (initial.name === name) return n.original;
    if (n.style !== "vmess" && n.style !== "ssr")
      return n.original.split("#")[0] + suffix;
  }
  const q = Object.fromEntries(params);
  if (n.style === "vmess") {
    const convert = (k, v) => {
      if (n.types[k] === "number") {
        if (!Number.isFinite(+v)) bad("数值无效");
        return +v;
      }
      if (n.types[k] === "boolean") {
        if (!["true", "false"].includes(v)) bad("布尔值无效");
        return v === "true";
      }
      return v;
    };
    for (const [k, v] of params) {
      if (["ps", "add", "id", "port"].includes(k)) bad("请使用上方基础字段");
      q[k] = convert(k, v);
    }
    return (
      "vmess://" +
      base64(
        JSON.stringify({
          ...q,
          ps: name,
          add: host,
          port: convert("port", port),
          id: user,
        }),
        false,
      )
    );
  }
  if (n.style === "ssr") {
    const query = params
      .filter(([k]) => !["protocol", "obfs", "remarks"].includes(k))
      .map(
        ([k, v]) =>
          k +
          "=" +
          (["group", "obfsparam", "protoparam"].includes(k) ? base64(v) : v),
      );
    if (name) query.push("remarks=" + base64(name));
    return (
      "ssr://" +
      base64(
        [host, port, q.protocol, user, q.obfs, base64(password)].join(":") +
          "/?" +
          query.join("&"),
      )
    );
  }
  let auth = user
    ? enc(user) + (password ? ":" + enc(password) : "")
    : enc(password);
  if (scheme === "ss")
    auth =
      user.startsWith("2022-") || n.style === "uri"
        ? enc(user) + ":" + enc(password)
        : base64(user + ":" + password);
  const query = params.map(([k, v]) => enc(k) + "=" + enc(v)).join("&");
  const url =
    scheme +
    "://" +
    (auth ? auth + "@" : "") +
    bracket(host) +
    ":" +
    port +
    (n.slash || "") +
    (query ? "?" + query : "") +
    suffix;
  if (url.length > 16000) bad("节点链接过长");
  return url;
}
