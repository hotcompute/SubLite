import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import {
  parseFeed,
  save,
  load,
  open,
  due,
  pull,
  b64,
  bytes,
} from "./state.mjs";
import { format, supported } from "./formats.mjs";
import { api, readSubscription } from "./api.mjs";
import app from "./public/bundle.mjs";
import { parse } from "yaml";
const raw = "trojan://pwd@example.org:443?sni=example.org#Test";
function setup() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync("schema.sql", "utf8"));
  const DB = {
    prepare(sql) {
      const q = db.prepare(sql);
      let args = [];
      return {
        bind(...a) {
          args = a;
          return this;
        },
        first() {
          return q.get(...args);
        },
        run() {
          return { meta: q.run(...args) };
        },
      };
    },
    batch: (ops) => ops.map((op) => op.run()),
  };
  const env = {
    DB,
    DATA_KEY: "12".repeat(32),
    PANEL_HOST: "panel.example.com",
    SUB_HOST: "sub.example.com",
    ACCESS_TEAM: "test",
    ACCESS_AUD: "test",
    ADMIN_EMAIL: "test@example.com",
  };
  const sub = {
    name: "personal",
    src: "全部",
    id: crypto.randomUUID(),
    enabled: true,
    rule: "智能分流",
    fmt: "URI",
  };
  const state = {
    nodes: parseFeed(raw, "source").nodes,
    subs: [sub],
    sources: [],
    catalog: [],
    custom: [],
    templates: [],
    rules: [],
    opts: Array(9).fill(true),
    period: "每天",
    offset: 0,
    at: "04:00",
    order: "",
    pat: "",
    rep: "",
  };
  return { env, db, sub, state };
}
test("encrypted D1, stale writes and authenticated reads", async () => {
  const { env, state, db } = setup();
  assert.equal(await save(env, state, 0, "save"), 1);
  assert.equal((await load(env)).state.nodes[0].url, raw);
  const row = db.prepare("select * from workspace").get();
  assert.ok(!row.sealed.includes("example.org"));
  await assert.rejects(open(env, row.sealed, 2));
  await assert.rejects(save(env, state, 0, "save"), /conflict/);
  assert.equal(await save(env, state, 1, "save"), 2);
});
test("public links respect host, signature, selection, revocation and admin separation", async () => {
  const { env, state, sub } = setup();
  const r = new Request("https://panel.example.com/api/export", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "https://panel.example.com",
      "x-sublite-ui": "1",
      "sec-fetch-site": "same-origin",
    },
    body: JSON.stringify({ id: sub.id, revision: 1, fmt: "URI" }),
  });
  sub.ids = [state.nodes[0].uid];
  state.nodes.push(...parseFeed(raw.replace("pwd", "other"), "other").nodes);
  await save(env, state, 0, "save");
  assert.equal((await app.fetch(r, env)).status, 401);
  assert.equal(
    (await app.fetch(new Request("https://sub.example.com/api/state"), env))
      .status,
    404,
  );
  const { link } = await (await api(r, env)).json();
  assert.equal(
    await (await readSubscription(new Request(link), env)).text(),
    raw,
  );
  assert.equal(
    (await readSubscription(new Request(link + "x"), env)).status,
    404,
  );
  sub.enabled = false;
  await save(env, state, 1, "save");
  assert.equal((await readSubscription(new Request(link), env)).status, 404);
});
test("feed parsing and clients", () => {
  const { sub, state } = setup();
  assert.equal(parseFeed(b64(bytes(raw)), "x").nodes.length, 1);
  const y = format(state, sub, "Mihomo / Clash").body;
  assert.equal(parse(y).proxies[0].password, "pwd");
  assert.equal(parseFeed(y, "x").nodes.length, 1);
  assert.equal(
    parseFeed(format(state, sub, "sing-box").body, "x").nodes.length,
    1,
  );
  for (const f of supported) assert.ok(format(state, sub, f).body.length > 10);
  const vless =
    "vless://" +
    crypto.randomUUID() +
    "@example.org:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01&fp=chrome&sni=example.com#A";
  state.nodes = parseFeed(
    vless + "\nhy2://pass@example.org:443#B",
    "test",
  ).nodes;
  assert.equal(
    JSON.parse(format(state, sub, "sing-box").body).outbounds.find(
      (x) => x.type === "vless",
    ).tls.reality.short_id,
    "01",
  );
  assert.equal(
    parse(format(state, sub, "Mihomo / Clash").body).proxies.length,
    2,
  );
});
test("failed refresh keeps valid rows, scheduled and manual modes", async () => {
  const { env, state } = setup(),
    a = {
      name: "source",
      cycle: "跟随全局",
      enabled: true,
      url: "https://example.org/feed",
      ua: "自动识别",
    };
  const uid = state.nodes[0].uid;
  await assert.rejects(pull(state, a, env, async () => new Response("")));
  assert.equal(state.nodes[0].uid, uid);
  await pull(state, a, env, async () => new Response(raw));
  assert.equal(state.nodes[0].uid, uid);
  assert.equal(due(state, a, Date.now()), false);
  assert.equal(due(state, a, Date.now() + 86400000), true);
  state.period = "仅手动";
  assert.equal(due(state, a, Date.now() + 86400000), false);
});
test("smart defaults route AI before Google and provide separate media selectors", () => {
  const html = readFileSync("SubLite.html", "utf8");
  const presets = html.slice(
    html.indexOf("const smartServices ="),
    html.indexOf("const presetCount="),
  );
  const { state, sub } = setup();
  const defaults = html.slice(
    html.indexOf("function defaults(fmt)"),
    html.indexOf("async function quick()"),
  );
  const { library, pick } = Function(
    "formats",
    "const library=[];" +
      presets +
      "const presetCount=library.length;" +
      defaults +
      ";return {library,pick:defaults}",
  )(supported);
  state.catalog = library;
  assert.deepEqual(pick("URI"), []);
  assert.deepEqual(pick("Base64"), []);
  for (const fmt of supported.slice(2)) {
    sub.external = pick(fmt);
    assert.equal(sub.external.length, 21);
    const { body } = format(state, sub, fmt);
    for (const domain of [
      "chatgpt.com",
      "nflxvideo.net",
      "googlevideo.com",
      "spotify.com",
      "bilibili.com",
    ])
      assert.ok(body.includes(domain), fmt);
    assert.ok(
      body.indexOf("gemini.google.com") < body.lastIndexOf("google.com"),
    );
    if (fmt === "Mihomo / Clash" || fmt === "Stash") {
      const y = parse(body);
      assert.ok(
        y.rules.includes("DOMAIN-SUFFIX,chatgpt.com,聊天助手 · ChatGPT"),
      );
      assert.ok(y.rules.includes("DOMAIN-SUFFIX,bilibili.com,DIRECT"));
      assert.equal(
        y["proxy-groups"].find((g) => g.name === "奈飞").proxies[0],
        "节点选择",
      );
      assert.equal(y.rules.at(-1), "MATCH,节点选择");
    } else if (fmt === "sing-box") {
      const y = JSON.parse(body);
      assert.equal(
        y.route.rules.find((r) => r.domain_suffix?.includes("chatgpt.com"))
          .outbound,
        "聊天助手 · ChatGPT",
      );
    } else assert.match(body, /chatgpt\.com,聊天助手 · ChatGPT/);
    sub.external[0].target = "直连";
    assert.ok(!format(state, sub, fmt).body.includes("ChatGPT"));
  }
});

import { parseNode, encodeNode, nodeKey } from "./links.mjs";
test("editor round-trips encoded credentials, Unicode, IPv6 and extension fields", () => {
  const url =
    "trojan://a%3Ab%40c+%23%25@[2001:db8::1]:443?sni=example.org&future=a+b%3D%26#%E6%97%A5%E6%9C%AC";
  const n = parseNode(url);
  assert.equal(n.password, "a:b@c+#%");
  assert.equal(n.name, "日本");
  assert.equal(n.host, "2001:db8::1");
  assert.equal(encodeNode(n), url);
  n.name = "东京 · 01";
  assert.equal(encodeNode(n).split("#")[0], url.split("#")[0]);
  n.port = "8443";
  n.password = "pa:ss+ #@&";
  const copy = parseNode(encodeNode(n));
  assert.deepEqual(copy.params, n.params);
  assert.equal(copy.password, n.password);
  assert.equal(copy.name, n.name);
  assert.equal(copy.port, "8443");
  assert.equal(
    nodeKey(url),
    nodeKey(
      url.replace(
        "sni=example.org&future=a+b%3D%26",
        "future=a+b%3D%26&sni=example.org",
      ),
    ),
  );
});
test("SIP002, legacy SS, SSR and VMess embedded names", () => {
  const id = crypto.randomUUID();
  const base = (x) => Buffer.from(x).toString("base64url");
  for (const url of [
    "ss://" +
      base("aes-256-gcm:p:ass") +
      "@example.org:8443/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.org#ss",
    "ss://" + base("aes-256-gcm:p:ass@example.org:8443"),
    "ssr://" +
      base(
        "example.org:8443:origin:aes-256-cfb:plain:" +
          base("p:ass") +
          "/?remarks=" +
          base("旧名字"),
      ),
    "vmess://" +
      base(
        JSON.stringify({
          add: "example.org",
          v: "2",
          id,
          port: 8443,
          net: "ws",
          type: "none",
          tls: "tls",
          ps: "旧名字",
          path: "/ws",
          aid: 0,
          extra: "a=b",
        }),
      ),
  ]) {
    const d = parseNode(url);
    d.name = "新名字";
    d.port = "443";
    const copy = parseNode(encodeNode(d));
    assert.equal(copy.name, "新名字");
    assert.equal(copy.port, "443");
    assert.deepEqual(copy.params, d.params);
    if (d.scheme !== "vmess") assert.equal(copy.password, "p:ass");
    else assert.equal(copy.user, id);
  }
});
test("invalid and ambiguous links fail before export", () => {
  for (const u of [
    "trojan://p@example.org:0",
    "ss://@@@@a:42",
    "trojan://p@host:65536",
    "vmess://#broken",
    "tuic://x:y@host:443",
    "trojan://p@a:443?sni=a&sni=b",
    "hy2://key@example.org:999-1",
    "trojan://p@host:443?foo=%0D%0A",
    "trojan://p@host:443?path=%zz",
    "trojan://p@host:443?__proto__=a",
    "vless://not-uuid@host:443",
    "trojan://a@b@host:443",
  ])
    assert.throws(() => parseNode(u));
});
test("native types and manual-only switch on seven client outputs", () => {
  const { sub, state } = setup();
  for (const f of supported.slice(2)) {
    sub.autoTest = true;
    const { body } = format(state, sub, f);
    assert.match(body, /手动选择/);
    assert.match(body, /自动选择/);
    if (f === "sing-box") {
      const { outbounds, route } = JSON.parse(body);
      assert.equal(route.final, "节点选择");
      assert.equal(outbounds[0].outbounds[0], "自动选择");
      assert.equal(outbounds.find((g) => g.type === "urltest").interval, "10m");
    } else if (f === "Mihomo / Clash" || f === "Stash") {
      const groups = parse(body)["proxy-groups"];
      assert.deepEqual(groups[0].proxies.slice(0, 2), ["自动选择", "手动选择"]);
      assert.equal(groups[2].type, "url-test");
      assert.equal(groups[2].interval, 600);
      assert.deepEqual(groups[1].proxies, groups[2].proxies);
    } else
      assert.ok(
        body.includes(
          f === "Quantumult X"
            ? "url-latency-benchmark=自动选择"
            : "自动选择 = url-test",
        ),
      );
    sub.autoTest = false;
    assert.doesNotMatch(
      format(state, sub, f).body,
      /自动选择|url-test|urltest|url-latency-benchmark/,
    );
  }
});
test("TUIC and Hysteria options survive native conversion, unknown fields never silently disappear", () => {
  const { sub, state } = setup();
  state.nodes = parseFeed(
    "tuic://" +
      crypto.randomUUID() +
      ":pass%3Ax@example.org:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#香港\nhy2://a%2Bb@example.org?obfs=salamander&obfs-password=x%26y#日本\n" +
      raw.replace("#Test", "&future=1#未知"),
    "a",
  ).nodes;
  const { body, warnings, skipped } = format(state, sub, "sing-box");
  assert.equal(skipped, 1);
  assert.match(warnings[0], /future/);
  const proxies = JSON.parse(body).outbounds;
  const t = proxies.find((p) => p.type === "tuic");
  assert.equal(t.password, "pass:x");
  assert.equal(t.congestion_control, "bbr");
  assert.equal(
    proxies.find((p) => p.type === "hysteria2").obfs.password,
    "x&y",
  );
  assert.match(format(state, sub, "URI").body, /future=1/);
});
test("local name edits survive a scheduled refresh and still match the original subscription", async () => {
  const { env, state } = setup();
  const n = state.nodes[0],
    d = parseNode(n.url);
  n.originalKey = nodeKey(n.url);
  n.name = d.name = "家用";
  n.url = encodeNode(d);
  await pull(
    state,
    { url: "https://example.org/sub", ua: "test", name: "source" },
    env,
    async () => new Response(raw),
  );
  assert.equal(state.nodes.length, 1);
  assert.equal(state.nodes[0].uid, n.uid);
  assert.equal(parseNode(state.nodes[0].url).name, "家用");
});
