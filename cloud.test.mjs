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
import { smartBindings, smartCatalog } from "./presets.mjs";
import { api, readSubscription } from "./api.mjs";
import { identifyClient } from "./downloads.mjs";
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
        all() {
          return { results: q.all(...args) };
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
test("format-specific subscription links serve the requested format", async () => {
  const { env, state, sub } = setup();
  sub.ids = [state.nodes[0].uid];
  await save(env, state, 0, "save");
  const exportFmt = (fmt, revision = 1) =>
    api(
      new Request("https://panel.example.com/api/export", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://panel.example.com",
          "x-sublite-ui": "1",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({ id: sub.id, revision, fmt }),
      }),
      env,
    );
  const converted = await exportFmt("sing-box", 0);
  assert.equal(converted.status, 200);
  const convertedBody = await converted.json();
  assert.match(convertedBody.link, /\?fmt=sing-box$/);
  assert.equal(
    await (await readSubscription(new Request(convertedBody.link), env)).text(),
    format(state, sub, "sing-box").body,
  );
  const original = await (await exportFmt("URI")).json();
  assert.equal(new URL(original.link).search, "");
  assert.equal(
    await (await readSubscription(new Request(original.link), env)).text(),
    format(state, sub, "URI").body,
  );
  assert.equal(
    (await readSubscription(new Request(convertedBody.link.replace("sing-box", "bad")), env)).status,
    404,
  );
});
test("save returns just the signed link and device downloads can be reviewed and revoked", async () => {
  const { env, db, sub, state } = setup();
  const id = crypto.randomUUID();
  const other = crypto.randomUUID();
  sub.devices = [{ id, name: "我的手机" }, { id: other, name: "家用电脑" }];
  const post = (path, input) => api(new Request("https://panel.example.com/api/" + path, {
    method: "POST",
    headers: {
      "content-type": "application/json", origin: "https://panel.example.com",
      "x-sublite-ui": "1", "sec-fetch-site": "same-origin",
    },
    body: JSON.stringify(input),
  }), env);
  const saved = await post("state", { state, revision: 0, linkFor: { id: sub.id, device: id } });
  assert.equal(saved.status, 200);
  const result = await saved.json();
  assert.deepEqual(Object.keys(result).sort(), ["link", "revision"]);
  assert.equal(result.revision, 1);
  const link = new URL(result.link);
  assert.equal(link.searchParams.get("device"), id);
  link.searchParams.set("fmt", "Mihomo / Clash");
  const pull = (url, userAgent = "Mihomo/1.19.36 Android private-text", ctx) =>
    readSubscription(new Request(url, { headers: { "user-agent": userAgent } }), env, ctx);
  const background = [];
  const output = await pull(link, undefined, { waitUntil: (promise) => background.push(promise) });
  assert.equal(background.length, 1);
  await Promise.all(background);
  assert.equal(output.status, 200);
  const yaml = parse(await output.text());
  assert.equal(yaml["mixed-port"], 7890);
  assert.ok(yaml.rules.some((rule) => rule.includes("chatgpt.com")));
  assert.equal((await pull(link)).status, 200);

  const wrongDevice = new URL(link);
  wrongDevice.searchParams.set("device", other);
  assert.equal((await pull(wrongDevice)).status, 404);
  wrongDevice.searchParams.delete("device");
  assert.equal((await pull(wrongDevice)).status, 404);
  const shared = await (await post("link", { id: sub.id })).json();
  assert.equal((await pull(shared.link, "not a known user agent")).status, 200);
  const recent = await (await post("downloads", { id: sub.id })).json();
  assert.deepEqual(recent.map(({device, fmt, client, pulls}) => ({device, fmt, client, pulls})).sort((a,b) => b.pulls-a.pulls), [
    { device: id, fmt: "Mihomo / Clash", client: "Mihomo · Android", pulls: 2 },
    { device: "", fmt: "URI", client: "未知客户端", pulls: 1 },
  ]);
  assert.ok(!JSON.stringify(db.prepare("SELECT * FROM download_activity").all()).includes("private-text"));
  assert.equal((await app.fetch(new Request("https://sub.example.com/api/downloads"), env)).status, 404);
  assert.equal((await api(new Request("https://panel.example.com/api/downloads"), env)).status, 403);

  sub.devices = sub.devices.filter((d) => d.id !== id);
  await save(env, state, 1, "save");
  assert.equal((await pull(link)).status, 404);
  assert.equal((await post("link", { id: sub.id, device: id })).status, 422);
  assert.equal((await pull(shared.link)).status, 200);
  const second = await (await post("link", { id: sub.id, device: other })).json();
  assert.equal((await pull(second.link)).status, 200);
  sub.downloadId = sub.id;
  sub.id = crypto.randomUUID();
  await save(env, state, 2, "save");
  assert.equal((await pull(second.link)).status, 404);
  assert.equal((await (await post("downloads", { id: sub.id })).json()).find((row) => row.device===id).pulls, 2);
});
test("auto links select a client format and count the delivered format for the signed device", async () => {
  const { env, db, state, sub } = setup();
  const device = crypto.randomUUID();
  sub.devices = [{ id: device, name: "测试设备" }];
  assert.equal(await save(env, state, 0, "save"), 1);
  const signedLink = await api(new Request("https://panel.example.com/api/link", {
    method: "POST",
    headers: {
      "content-type": "application/json", origin: "https://panel.example.com",
      "x-sublite-ui": "1", "sec-fetch-site": "same-origin",
    },
    body: JSON.stringify({ id: sub.id, device }),
  }), env);
  assert.equal(signedLink.status, 200);
  const url = new URL((await signedLink.json()).link);
  const pull = (userAgent) => app.fetch(new Request(url, {
    headers: userAgent ? { "User-Agent": userAgent } : {},
  }), env);
  const shadowrocket = "Shadowrocket/2.2.70 (iPhone; iOS 18)";
  const cases = [
    [shadowrocket, "Base64", "Shadowrocket · iOS"],
    ["Shadowrocket/2.2.70 (iPad13,4; iOS 18)", "Base64", "Shadowrocket · iPadOS"],
    ["Shadowrocket/2.2.70 AppleTV14,1", "Base64", "Shadowrocket · tvOS"],
    ["Clash.Meta/1.19.0 Linux", "Mihomo / Clash", "Clash Meta · Linux"],
    ["ClashVergeRev/2.4 Windows", "Mihomo / Clash", "Clash Verge · Windows"],
    ["ClashForWindows/0.20.39", "Mihomo / Clash", "Clash · Windows"],
    ["Stash/3.0 Macintosh", "Stash", "Stash · macOS"],
    ["SFA/1.12 Android", "sing-box", "sing-box · Android"],
    ["Quantumult%20X/1.5 iPhone", "Quantumult X", "Quantumult X · iOS"],
    ["Surge/6.0 Mac OS X", "Surge", "Surge · macOS"],
    ["Loon/3.2 iPhone", "Loon", "Loon · iOS"],
    ["Mozilla/5.0 (Macintosh) Chrome/130", "Base64", "Chrome · macOS"],
    [undefined, "Base64", "未知客户端"],
  ];
  url.searchParams.set("fmt", "auto");
  for (const [userAgent, fmt] of cases) {
    const response = await pull(userAgent);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("vary"), "User-Agent");
    const body = await response.text();
    assert.equal(body, format(state, sub, fmt).body);
    if (fmt === "Base64") assert.equal(Buffer.from(body, "base64").toString(), raw);
  }
  assert.deepEqual(db.prepare("SELECT device, fmt, client, pulls FROM download_activity ORDER BY rowid").all()
    .map((row) => Object.values(row)), cases.map(([, fmt, label]) => [device, fmt, label, 1]));

  url.searchParams.set("fmt", "Shadowrocket");
  const config = await pull(shadowrocket);
  assert.equal(config.status, 200);
  assert.equal(config.headers.get("vary"), null);
  assert.match(await config.text(), /^\[Proxy\]/m);
  url.searchParams.delete("fmt");
  assert.equal(await (await pull(shadowrocket)).text(), raw);
  url.searchParams.delete("device");
  url.searchParams.set("fmt", "auto");
  assert.equal((await pull(shadowrocket)).status, 404);
  assert.equal((await load(env)).revision, 1);
});

test("each configuration uses its own template when exported for a different client", () => {
  const { state, sub } = setup();
  sub.fmt = "sing-box";
  sub.rule = "全局代理";
  sub.rulesByFormat = { Stash: "全局代理" };
  assert.deepEqual(JSON.parse(format(state, sub, sub.fmt).body).route.rules.filter(rule => rule.action !== "hijack-dns"), []);
  assert.deepEqual(parse(format(state, sub, "Stash").body).rules, ["MATCH,节点选择"]);
  assert.ok(parse(format(state, sub, "Mihomo / Clash").body).rules.some(rule => rule.includes("chatgpt.com")));
  assert.match(format(state, sub, "Quantumult X").body, /host-suffix,chatgpt\.com,/);
  assert.equal(Buffer.from(format(state, sub, "Base64").body, "base64").toString(), raw);
});

test("client policy overlays keep existing device links and rules independent without upstream fetches", async (t) => {
  const { env, db, state, sub } = setup();
  state.nodes = parseFeed(
    "trojan://fixture@hk.example.org:443#HK01\ntrojan://fixture@jp.example.org:443#JP01", "fixture",
  ).nodes;
  const device = crypto.randomUUID();
  sub.fmt = "Mihomo / Clash";
  sub.devices = [{ id: device, name: "测试设备" }];
  sub.external = [{ id: "keep-custom", target: "直连", policy: "直连" }];
  state.custom.push({
    id: "keep-custom", fmt: "Mihomo / Clash", name: "已有规则",
    kind: "domain", content: "DOMAIN,custom.example",
  });
  const post = (path, body) => api(new Request("https://panel.example.com/api/" + path, {
    method: "POST", headers: {
      "content-type": "application/json", origin: "https://panel.example.com",
      "x-sublite-ui": "1", "sec-fetch-site": "same-origin",
    }, body: JSON.stringify(body),
  }), env);
  await save(env, state, 0, "save");
  const oldLink = (await (await post("link", { id: sub.id, device })).json()).link;
  sub.policyByFormat = {
    "Mihomo / Clash": { preset: "stable-v1", mode: "manual", final: "代理", targets: { netflix: "region:香港" } },
    "sing-box": { preset: "stable-v1", mode: "manual", final: "代理", targets: { netflix: "region:日本" } },
    Surge: { preset: "stable-v1", mode: "priority", final: "直连", targets: { netflix: "region:日本" } },
  };
  await save(env, state, 1, "save");
  t.mock.method(globalThis, "fetch", () => { throw new Error("Unexpected upstream HTTP request"); });
  const auto = new URL(oldLink);
  auto.searchParams.set("fmt", "auto");
  const pull = (ua) => app.fetch(new Request(auto, { headers: { "user-agent": ua } }), env);
  const clash = await pull("Mihomo/1.19 Android");
  assert.equal(clash.status, 200);
  const yaml = parse(await clash.text());
  assert.equal(yaml["proxy-groups"][0].type, "select");
  assert.ok(yaml.rules.includes("DOMAIN-SUFFIX,netflix.com,HK01"));
  assert.ok(yaml.rules.includes("DOMAIN,custom.example,DIRECT"));
  assert.ok(yaml.rules.includes("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
  assert.equal(yaml.rules.at(-1), "MATCH,节点选择");
  assert.deepEqual(yaml["rule-providers"], {});
  const surge = await pull("Surge/6.0 Mac");
  assert.equal(surge.status, 200);
  const ini = await surge.text();
  assert.match(ini, /^故障转移 = fallback, HK01, JP01, interval=600$/m);
  assert.match(ini, /^DOMAIN-SUFFIX,netflix\.com,JP01$/m);
  assert.match(ini, /^FINAL,DIRECT$/m);
  assert.doesNotMatch(ini, /custom\.example/);
  const sing = await pull("sing-box/1.12.14 (iOS)");
  assert.equal(sing.status, 200);
  const config = await sing.json();
  assert.deepEqual(config.route.rule_set, []);
  assert.equal(config.route.rules.find(rule => rule.domain_suffix?.includes("netflix.com")).outbound, "JP01");
  const fallback = await pull("Mozilla/5.0 (Macintosh) Chrome/130");
  assert.equal(fallback.status, 200);
  assert.equal(Buffer.from(await fallback.text(), "base64").toString(), state.nodes.map(n => n.url).join("\n"));
  const current = await load(env);
  assert.equal(current.revision, 2);
  assert.deepEqual(current.state.subs[0], sub);
  assert.deepEqual(db.prepare("SELECT device, fmt, pulls FROM download_activity ORDER BY rowid").all()
    .map(row => Object.values(row)), [[device, "Mihomo / Clash", 1], [device, "Surge", 1],
    [device, "sing-box", 1], [device, "Base64", 1]]);
});

test("stable rules emit native policy groups and custom-only can explicitly clear defaults", () => {
  const { state, sub } = setup();
  sub.fmt = "Mihomo / Clash";
  sub.policyPlugin = "stable-v1";
  const make = (fmt, mode, preset = "stable-v1", options) => format(state, {
    ...sub, policyByFormat: { [fmt]: { preset, mode, final: "代理", targets: {} } },
  }, fmt, options).body;
  const stash = parse(make("Stash", "priority"));
  assert.ok(stash["proxy-groups"].some(group => group.type === "fallback"));
  assert.match(make("Loon", "priority"), /^故障转移 = fallback, .+, url=https:\/\/[^,]+, interval=600$/m);
  assert.doesNotMatch(make("Loon", "priority"), /\[Remote Rule]/);
  assert.match(make("Loon", "priority", "stable-v1", { mirror: "public", publicMirror: "https://r2.example.net/v1/" }), /\[Remote Rule]\nhttps:\/\/.+\.list, policy=节点选择/);
  assert.match(make("Shadowrocket", "latency"), /^自动选择 = url-test,/m);
  assert.doesNotMatch(make("Shadowrocket", "latency"), /^RULE-SET,/m);
  assert.match(make("Shadowrocket", "latency", "stable-v1", { mirror: "public", publicMirror: "https://r2.example.net/v1/" }), /^RULE-SET,https:\/\/.+\.list,节点选择$/m);
  const qx = make("Quantumult X", "priority");
  assert.match(qx, /^available=节点选择,/m);
  assert.doesNotMatch(qx, /\[filter_remote]/);
  assert.match(make("Quantumult X", "priority", "stable-v1", { mirror: "public", publicMirror: "https://r2.example.net/v1/" }),
    /\[filter_remote]\nhttps:\/\/.+\.qx\.list, tag=set0, force-policy=节点选择/);
  assert.match(qx, /^final,节点选择$/m);
  const sing = JSON.parse(make("sing-box", "latency"));
  assert.equal(sing.outbounds[0].default, "自动选择");
  assert.equal(sing.outbounds.find(out => out.tag === "自动选择").type, "urltest");
  assert.deepEqual(sing.route.rule_set, []);
  assert.ok(sing.route.rules.every(rule => !rule.rule_set));
  const aiIndex = sing.route.rules.findIndex(rule => rule.domain_suffix?.includes("chatgpt.com"));
  const googleIndex = sing.route.rules.findIndex(rule => rule.domain_suffix?.includes("google.com"));
  assert.ok(aiIndex >= 0 && aiIndex < googleIndex);
  const geminiIndex = sing.route.rules.findIndex(rule => rule.domain_suffix?.includes("gemini.google.com"));
  assert.ok(geminiIndex >= 0 && geminiIndex < googleIndex);
  assert.equal(sing.route.rules.find(rule => rule.domain_suffix?.includes("alipay.com")).outbound, "direct");
  const xray = JSON.parse(make("Xray", "fixed"));
  assert.deepEqual(xray.routing.balancers, []);
  assert.ok(xray.routing.rules.at(-1).outboundTag.startsWith("线路0"));
  assert.deepEqual(parse(make("Mihomo / Clash", "manual", "custom")).rules, ["MATCH,节点选择"]);
  sub.external = smartBindings(sub.fmt);
  assert.deepEqual(parse(make("Mihomo / Clash", "manual", "empty")).rules, ["MATCH,节点选择"]);
  const unavailable = { preset: "stable-v1", mode: "manual", final: "代理", targets: { netflix: "region:香港" } };
  const fallback = format(state, { ...sub, policyByFormat: { [sub.fmt]: unavailable } }, sub.fmt, { preview: true });
  assert.equal(fallback.strategy.routes.find(row => row.name === "Netflix").target, "节点选择");
  assert.match(fallback.warnings.join(" "), /Netflix 的自定义出口暂不可用/);
  assert.equal(unavailable.targets.netflix, "region:香港");
});

test("sing-box keeps explicitly bound remote rules alongside offline defaults", () => {
  const { state, sub } = setup();
  const url = "https://rules.example.org/personal.srs";
  state.custom.push({ id: "personal", fmt: "sing-box", name: "个人规则", kind: "rule-set", content: url });
  sub.policyPlugin = "stable-v1";
  sub.external = [{ id: "personal", target: "拒绝" }];
  const { route } = JSON.parse(format(state, sub, "sing-box").body);
  assert.deepEqual(route.rule_set.map(({ type, format, url }) => ({ type, format, url })), [
    { type: "remote", format: "binary", url },
  ]);
  assert.deepEqual(route.rules.find(rule => rule.rule_set), { rule_set: [route.rule_set[0].tag], action: "reject" });
  assert.ok(route.rules.some(rule => rule.domain_suffix?.includes("youtube.com")));
});

test("Mihomo and sing-box keep native service selectors and saved routing precedence", () => {
  const { state, sub } = setup();
  state.nodes = parseFeed("trojan://fixture@hk.example.org:443#AI%20%E6%9C%8D%E5%8A%A1\n" +
    "trojan://fixture@jp.example.org:443#JP01", "fixture").nodes;
  sub.policyPlugin = "stable-v1";
  const domains = [["chatgpt.com", "ChatGPT", "AI 服务 2"], ["sora.com", "ChatGPT", "AI 服务 2"],
    ["claude.ai", "Claude", "AI 服务 2"], ["gemini.google.com", "Gemini", "AI 服务 2"],
    ["githubcopilot.com", "Copilot", "AI 服务 2"], ["openrouter.ai", "其他 AI", "AI 服务 2"],
    ["netflix.com", "Netflix", "节点选择"], ["fast.com", "Netflix", "节点选择"],
    ["youtube.com", "YouTube", "流媒体"], ["disneyplus.com", "Disney+ / Hulu", "流媒体"],
    ["tv.apple.com", "Apple TV+", "流媒体"], ["dazn.com", "其他流媒体", "流媒体"], ["twitch.tv", "Twitch", "流媒体"]];
  for (const fmt of ["sing-box", "Mihomo / Clash"]) {
    sub.policyByFormat = undefined;
    const sb = fmt === "sing-box";
    state.custom = [{ id: "custom-test", fmt, name: "自定义", kind: "文本",
      content: sb ? '{"rules":[{"domain_suffix":["example.org"]}]}' : "DOMAIN-SUFFIX,example.org" }];
    sub.external = [...smartBindings(fmt), { id: "custom-test", target: "直连" }];
    const make = () => sb ? JSON.parse(format(state, sub, fmt).body) : parse(format(state, sub, fmt).body);
    const groups = config => sb ? config.outbounds : config["proxy-groups"];
    const target = (config, host) => {
      if (sb) {
        const rule = config.route.rules.find(rule => rule.domain_suffix?.includes(host));
        return rule?.outbound ?? rule?.action;
      }
      return config.rules.find(rule => rule.startsWith("DOMAIN-SUFFIX," + host + ","))?.split(",")[2];
    };
    const initial = make();
    for (const [domain, tag, parent] of domains) {
      const group = groups(initial).find(out => (out.tag ?? out.name) === tag);
      assert.equal(group?.type, sb ? "selector" : "select", tag);
      if (sb) assert.deepEqual(group.outbounds, [parent, "AI 服务", "JP01", "direct"]);
      else {
        assert.deepEqual(group.proxies, [parent, "DIRECT"]);
        assert.equal(group["include-all-proxies"], true);
        assert.equal(group["default-selected"], parent);
      }
      assert.equal(target(initial, domain), tag, domain);
    }
    assert.equal(groups(initial).filter(out => ["urltest", "url-test"].includes(out.type)).length, 1);
    assert.equal(target(initial, "google.com"), "节点选择");
    assert.equal(target(initial, "example.org"), sb ? "direct" : "DIRECT");
    if (sb) assert.deepEqual(initial.route.rule_set, []);
    else assert.deepEqual(initial.dns["proxy-server-nameserver"], [
      "https://223.5.5.5/dns-query#DIRECT", "https://223.6.6.6/dns-query#DIRECT",
    ]);

    sub.policyByFormat = { [fmt]: { preset: "stable-v1", mode: "manual", final: "直连",
      targets: { ai: "代理", "ai-claude": "直连", netflix: "region:日本", media: "拒绝" } } };
    const overridden = make();
    assert.equal(target(overridden, "chatgpt.com"), "节点选择");
    assert.equal(target(overridden, "claude.ai"), sb ? "direct" : "DIRECT");
    assert.equal(target(overridden, "netflix.com"), "JP01");
    assert.equal(target(overridden, "youtube.com"), sb ? "reject" : "REJECT");
    assert.equal(sb ? overridden.route.final : overridden.rules.at(-1), sb ? "direct" : "MATCH,DIRECT");
    assert.equal(groups(overridden).some(out => ["AI 服务 2", "Netflix", "流媒体"].includes(out.tag ?? out.name)), false);
  }
});

test("airport DoH overrides use each application's native DNS fields and preserve default routing", async () => {
  const { env, state, sub } = setup();
  const primary = "https://dns.example.net/dns-query", secondary = "https://192.0.2.10/dns-query";
  const source = { name: "source", enabled: true, mode: "manual", ua: "test", url: "", cycle: "", nodeDNS: [primary, secondary] };
  state.sources = [source];
  sub.policyPlugin = "stable-v1";
  source.nodeDNS = ["https://user:token@example.net/dns-query"];
  await assert.rejects(save(env, state, 0, "save"));
  source.nodeDNS = [primary, secondary];
  assert.equal(await save(env, state, 0, "save"), 1);
  for (const fmt of ["Mihomo / Clash", "Stash"]) {
    const { dns, rules } = parse(format(state, sub, fmt).body);
    assert.deepEqual(dns["proxy-server-nameserver-policy"]["example.org"],
      source.nodeDNS.map(host => fmt === "Stash" ? host : host + "#DIRECT"));
    assert.equal(dns["proxy-server-nameserver"].length, 2);
    assert.ok(rules.some(rule => rule.includes("chatgpt.com")));
  }
  const { dns, inbounds } = JSON.parse(format(state, sub, "sing-box").body);
  assert.equal(inbounds.find(inbound => inbound.tag === "node-dns-in").listen, "127.0.0.1");
  const rules = dns.rules.filter(rule => rule.domain?.includes("example.org"));
  assert.deepEqual(rules.map(rule => rule.action), ["evaluate", "respond", "route"]);
  assert.equal(dns.servers.find(server => server.tag === rules[0].server).server, "dns.example.net");
  assert.equal(dns.servers.find(server => server.tag === rules[2].server).server, "192.0.2.10");
  assert.match(format(state, sub, "Surge").body, /^example\.org = server:https:\/\/dns\.example\.net\/dns-query,/m);
  assert.match(format(state, sub, "Shadowrocket").body, /^example\.org = server:https:\/\/dns\.example\.net\/dns-query/m);
  assert.match(format(state, sub, "Quantumult X").body, /^doh-server = \/example\.org\/https:\/\/dns\.example\.net\/dns-query/m);
  assert.match(format(state, sub, "Loon").body, /server-dns="https:\/\/dns\.example\.net\/dns-query,https:\/\/192\.0\.2\.10\/dns-query"/);
  assert.equal(JSON.parse(format(state, sub, "Xray").body).dns.servers[0].address, "https+local://dns.example.net/dns-query");
  assert.equal(Buffer.from(format(state, sub, "Base64").body, "base64").toString(), raw);
  assert.deepEqual((await load(env)).state.sources[0], source);
});

test("signed sing-box subscriptions retain full HY2 pins for every request agent and count each pull once", async () => {
  const { env, db, state, sub } = setup();
  const device = { id: crypto.randomUUID(), name: "测试设备" };
  Object.assign(sub, { fmt: "sing-box", policyPlugin: "stable-v1", devices: [device] });
  const pin = "ab".repeat(32);
  const [pinned] = parseFeed("hy2://fixture@pinned.example.org:443?pinSHA256=" + pin, "source").nodes;
  state.nodes = [pinned];
  await save(env, state, 0, "save");
  const post = (path, input) => api(new Request(`https://${env.PANEL_HOST}/api/${path}`, {
    method: "POST", headers: { "content-type": "application/json", origin: `https://${env.PANEL_HOST}`,
      "x-sublite-ui": "1", "sec-fetch-site": "same-origin" }, body: JSON.stringify(input),
  }), env);
  const url = new URL((await (await post("link", { id: sub.id, device: device.id })).json()).link);
  url.searchParams.set("fmt", "auto");
  const pull = (agent, link = url) => app.fetch(new Request(link, { headers: { "User-Agent": agent } }), env);
  const total = () => db.prepare("SELECT coalesce(sum(pulls), 0) AS count FROM download_activity").get().count;
  const savedLink = new URL(url);
  savedLink.searchParams.set("sb-pin", "1");
  const fixed = new URL(url);
  fixed.searchParams.set("fmt", "sing-box");
  const requests = [
    ["sing-box/1.15.0-alpha.18 (macOS)", url],
    ["SFA/1.15.0 (Android)", url],
    ["sing-box/1.12.14 (macOS)", url],
    ["SFA/1.15.0 (Android)", savedLink],
    ["Unknown/1.0", fixed],
  ];
  for (const [i, [agent, link]] of requests.entries()) {
    const response = await pull(agent, link);
    assert.equal(response.status, 200, agent);
    assert.equal(response.headers.get("vary"), link === fixed ? null : "User-Agent");
    assert.equal(response.headers.get("x-sublite-skipped"), "0");
    const config = JSON.parse(await response.text());
    const { tls } = config.outbounds.find(out => out.type === "hysteria2");
    assert.deepEqual(tls.certificate_sha256, [Buffer.from(pin, "hex").toString("base64")]);
    assert.equal(tls.insecure, undefined);
    assert.equal(config.route.default_domain_resolver, "resolved-nodes");
    const local = config.inbounds.find(item => item.tag === "node-dns-in");
    const resolver = config.dns.servers.find(item => item.tag === "resolved-nodes");
    assert.equal(resolver.server_port, local.listen_port);
    assert.equal(resolver.server, local.listen);
    assert.equal(local.network, "udp");
    assert.equal(total(), i + 1);
  }
  const panelExport = await post("export", { id: sub.id, fmt: "sing-box" });
  assert.equal(panelExport.status, 200);
  const exportResult = await panelExport.json();
  assert.equal(new URL(exportResult.link).searchParams.get("sb-pin"), null);
  assert.equal(exportResult.body, format(state, sub, "sing-box").body);
  assert.equal(total(), requests.length);
  const current = await load(env);
  assert.equal(current.revision, 1);
  assert.deepEqual(current.state.subs, [sub]);
});

test("default client profiles and counters survive loss of GitHub, the primary host, or a rule mirror", async (t) => {
  const { env, db, state, sub } = setup();
  env.SUB_BACKUP_HOST = "backup.example.com";
  env.RULE_MIRROR_URL = "https://r2.example.net/v1/";
  state.distribution = { custom: "https://mirror.example.org/v1/", "resource_parser_url": "https://parse.example.org/qx.js" };
  const device = crypto.randomUUID();
  Object.assign(sub, { policyPlugin: "stable-v1", fmt: "Mihomo / Clash", devices: [{ id: device, name: "测试设备" }] });
  await save(env, state, 0, "save");
  const post = (path, input) => api(new Request(`https://${env.PANEL_HOST}/api/${path}`, {
    method: "POST", headers: { "content-type": "application/json", origin: `https://${env.PANEL_HOST}`,
      "x-sublite-ui": "1", "sec-fetch-site": "same-origin" }, body: JSON.stringify(input),
  }), env);
  const info = await api(new Request(`https://${env.PANEL_HOST}/api/state`, {
    headers: { "x-sublite-ui": "1", "sec-fetch-site": "same-origin" },
  }), env);
  const distribution = await info.json();
  assert.equal(distribution.backupHost, env.SUB_BACKUP_HOST);
  assert.equal(distribution.publicMirror, env.RULE_MIRROR_URL);
  const primary = new URL((await (await post("link", { id: sub.id, device })).json()).link);
  const backup = new URL((await (await post("link", { id: sub.id, device, entry: "backup" })).json()).link);
  assert.equal(primary.pathname, backup.pathname);
  assert.equal(backup.hostname, env.SUB_BACKUP_HOST);
  assert.equal(backup.search, primary.search);
  assert.equal((await post("link", { id: sub.id, entry: "other.example.org" })).status, 422);
  const badHost = new URL(backup);
  badHost.hostname = "other.example.org";
  assert.equal((await app.fetch(new Request(badHost), env)).status, 403);
  assert.equal((await app.fetch(new Request(`https://${env.SUB_BACKUP_HOST}/api/state`), env)).status, 404);
  // Block client transport independently of the Worker. Any Worker fetch is also a regression.
  const workerFetch = t.mock.method(globalThis, "fetch", () => { throw Error("Unexpected worker fetch"); });
  let unavailable;
  const get = (url, ua) => {
    if (url.hostname === unavailable) return Promise.reject(Error("Host unavailable"));
    return app.fetch(new Request(url, { headers: { "User-Agent": ua } }), env);
  };
  const clients = [
    ["Mihomo / Clash", "Mihomo/1.19 macOS"], ["Stash", "Stash/3.6 iOS"], ["sing-box", "sing-box/1.15.0-beta.7 Android"],
    ["Surge", "Surge/6.0 macOS"], ["Shadowrocket", "Shadowrocket/2.2 iOS", true],
    ["Base64", "Shadowrocket/2.2 iOS"], ["Quantumult X", "Quantumult%20X/1.9 iOS"],
    ["Loon", "Loon/3.3 iOS"], ["Xray", "Xray/26.12 Linux", true], ["URI", "curl/8.0 Linux", true],
    ["Base64", "Unknown/1.0"],
  ];
  const pulls = db.prepare("SELECT coalesce(sum(pulls), 0) AS count FROM download_activity WHERE device=? AND fmt=? AND client=?");
  for (unavailable of ["raw.githubusercontent.com", env.SUB_HOST, "mirror.example.org"]) {
    for (const [fmt, ua, fixed] of clients) {
      const { label } = identifyClient(ua);
      const initial = pulls.get(device, fmt, label).count;
      const link = new URL(primary);
      link.searchParams.set("fmt", fixed ? fmt : "auto");
      if (unavailable === env.SUB_HOST) {
        await assert.rejects(get(link, ua), /Host unavailable/);
        assert.equal(pulls.get(device, fmt, label).count, initial);
        link.hostname = backup.hostname;
      }
      const response = await get(link, ua);
      assert.equal(response.status, 200, `${fmt} with ${unavailable} unavailable`);
      assert.equal(response.headers.get("cache-control"), "private, no-store");
      const body = await response.text();
      assert.equal(body, format(state, sub, fmt).body);
      assert.doesNotMatch(body, /raw\.githubusercontent\.com|mirror\.example\.org|parse\.example\.org/);
      if (fmt === "Base64") assert.equal(Buffer.from(body, "base64").toString(), raw);
      else if (fmt === "URI") assert.equal(body, raw);
      else if (["Surge", "Shadowrocket", "Quantumult X", "Loon"].includes(fmt)) {
        const qx = fmt === "Quantumult X";
        assert.match(body, qx ? /^\[server_local]\ntrojan=/m : /^\[Proxy]\nTest = trojan,/im);
        assert.match(body, qx ? /^\[policy]\nurl-latency-benchmark=节点选择,/m : /^\[Proxy Group]\n节点选择 = select,/m);
        assert.match(body, qx ? /^host-suffix,chatgpt\.com,节点选择$/m : /^DOMAIN-SUFFIX,chatgpt\.com,节点选择$/m);
        assert.match(body, qx ? /^final,节点选择$/m : /^FINAL,节点选择$/m);
      } else {
        assert.ok(parseFeed(body, "roundtrip").nodes.length > 0, `${fmt} imports a node`);
        assert.match(body, /chatgpt\.com/);
      }
      assert.equal(pulls.get(device, fmt, label).count, initial + 1);
    }
  }
  const optedIn = new URL(backup);
  optedIn.searchParams.set("fmt", "auto");
  optedIn.searchParams.set("mirror", "custom");
  optedIn.searchParams.set("parser", "1");
  const selected = await get(optedIn, "Quantumult%20X/1.9 iOS");
  assert.equal(selected.status, 200);
  const withMirror = await selected.text();
  assert.match(withMirror, /https:\/\/mirror\.example\.org\/v1\/ai\.qx\.list/);
  assert.match(withMirror, /resource_parser_url = https:\/\/parse\.example\.org\/qx\.js/);
  optedIn.searchParams.set("mirror", "public");
  const fromR2 = JSON.parse(await (await get(optedIn, "sing-box/1.15.0-beta.7")).text());
  assert.ok(fromR2.route.rule_set.every(rule => rule.url.startsWith(env.RULE_MIRROR_URL)));
  assert.equal(fromR2.route.rule_set.length, 6);
  assert.ok(fromR2.route.rule_set.every(rule => rule.http_client.detour === "direct"));

  assert.equal(workerFetch.mock.callCount(), 0);
  assert.deepEqual(await load(env), { revision: 1, state });
  sub.devices = [];
  await save(env, state, 1, "save");
  assert.equal((await get(backup, "Mihomo/1.19 macOS")).status, 404);
});

test("mirror and resource parser are independent opt-ins with format-specific URLs", () => {
  const { state, sub } = setup();
  sub.policyPlugin = "stable-v1";
  state.distribution = {
    domestic: "https://domestic.example.org/rules/v1", international: "https://abroad.example.org/v1/",
    custom: "https://custom.example.org/rules/", "resource_parser_url": "https://custom.example.org/qx.js",
    "resource-parser": "https://custom.example.org/loon.js",
  };
  const render = (fmt, options) => format(state, sub, fmt, options).body;
  const yaml = parse(render("Mihomo / Clash", { mirror: "domestic" }));
  assert.ok(Object.values(yaml["rule-providers"]).every(rule => rule.url.startsWith("https://domestic.example.org/rules/v1/")));
  assert.equal(Object.keys(yaml["rule-providers"]).length, 6);
  assert.match(render("Surge", { mirror: "international" }), /^RULE-SET,https:\/\/abroad\.example\.org\/v1\/ai\.list,/m);
  assert.match(render("Loon", { mirror: "custom", useParser: true }), /^resource-parser = https:\/\/custom\.example\.org\/loon\.js$/m);
  assert.match(render("Quantumult X", { mirror: "custom", useParser: true }), /^resource_parser_url = https:\/\/custom\.example\.org\/qx\.js$/m);
  assert.match(render("Quantumult X", { mirror: "custom" }), /\/ai\.qx\.list/);
  assert.match(render("sing-box", { mirror: "custom" }), /\/ai\.json/);
  assert.equal(render("Xray", { mirror: "custom", useParser: true }), render("Xray"));
  assert.equal(render("Stash", { mirror: "https://unapproved.example.org/" }), render("Stash"));
  const customRule = "https://rules.example.org/personal.list";
  state.custom = ["Quantumult X", "Loon"].map(fmt => ({ id: "personal", fmt, content: customRule, kind: "rule-set" }));
  sub.external = [{ id: "personal", target: "拒绝" }];
  const qx = render("Quantumult X", { mirror: "custom", useParser: true });
  assert.match(qx, /personal\.list, tag=set0, force-policy=reject, opt-parser=true, enabled=true/);
  assert.match(qx, /ai\.qx\.list, tag=set1, force-policy=节点选择, enabled=true/);
  assert.doesNotMatch(qx, /host-suffix,github\.io,/);
  assert.match(render("Loon"), /\[Remote Rule]\nhttps:\/\/rules\.example\.org\/personal\.list, policy=REJECT/);
  delete state.distribution.custom;
  assert.equal(render("sing-box", { mirror: "custom" }), render("sing-box"));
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
  const { state, sub } = setup();
  assert.equal(smartCatalog.length, 21 * supported.slice(2).length);
  assert.deepEqual(smartBindings("URI"), []);
  assert.deepEqual(smartBindings("Base64"), []);
  for (const fmt of supported.slice(2)) {
    sub.external = smartBindings(fmt);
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
    } else if (fmt === "Xray") {
      const cfg = JSON.parse(body);
      assert.equal(
        cfg.routing.rules.find((x) => x.domain?.includes("domain:chatgpt.com"))
          .balancerTag,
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
test("native types and manual-only switch on native client outputs", () => {
  const { sub, state } = setup();
  for (const f of supported.slice(2)) {
    sub.autoTest = true;
    const { body } = format(state, sub, f);
    if (f !== "Xray") assert.match(body, /手动选择/);
    assert.match(body, /自动选择/);
    if (f === "Xray") {
      const cfg = JSON.parse(body);
      assert.equal(cfg.observatory.probeInterval, "10m");
      assert.equal(cfg.routing.rules.at(-1).balancerTag, "自动选择");
    } else if (f === "sing-box") {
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
  const { body, warnings, skipped, exported, ignored } = format(
    state,
    sub,
    "sing-box",
  );
  assert.equal(skipped, 0);
  assert.equal(exported, 3);
  assert.match(warnings.join(" "), /future/);
  assert.ok(ignored.some((x) => x.field === "future" && !x.security));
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
test("HY2 range aliases, intervals and re-import", () => {
  const { state, sub } = setup();
  for (const addr of [
    "443?mport=2000-2010,3000",
    "443?ports=2000-2010,3000",
    "2000-2010,3000?group=test",
  ]) {
    state.nodes = parseFeed(
      "hy2://pass@example.org:" +
        addr +
        "&hop_interval=1m&obfs=salamander&obfs_password=pass#HK01",
      "a",
    ).nodes;
    for (const f of ["sing-box", "Mihomo / Clash", "Xray"]) {
      const { body } = format(state, sub, f);
      if (f === "Xray") {
        const masks =
          JSON.parse(body).outbounds[0].streamSettings.finalmask.udp;
        assert.deepEqual(masks[1].settings, {
          mode: "intervalRemote",
          interval: 60,
          remotePorts: "2000-2010,3000",
        });
      } else {
        const again = parseFeed(body, "a").nodes;
        assert.equal(again.length, 1);
        const p = JSON.parse(
          format({ ...state, nodes: again }, sub, "sing-box").body,
        ).outbounds.at(-1);
        assert.deepEqual(p.server_ports, ["2000:2010", "3000:3000"]);
        assert.equal(p.hop_interval, "60s");
      }
    }
  }
  for (const q of [
    "ports=0-100",
    "mport=20-40,30",
    "ports=65536,443",
    "ports=123-124&hopInterval=1",
    "ports=100-101&mport=200-201",
    "hopInterval=10",
  ])
    assert.throws(() => parseNode("hy2://p@host:443?" + q));
});
test("aliases, region pools, fallback and probing opt-out", () => {
  const { state, sub } = setup();
  const base =
    "vless://" +
    crypto.randomUUID() +
    "@example.org:443?security=tls&servername=test.example&peer=test.example&client-fingerprint=chrome&packet_encoding=xudp";
  assert.throws(() => parseNode(base + "&sni=other.example"));
  state.nodes = parseFeed(
    base +
      "#香港01\n" +
      raw.replace("Test", "JP02") +
      "\n" +
      raw.replace("pwd", "pwd2").replace("Test", "香港03"),
    "a",
  ).nodes;
  for (const f of ["Mihomo / Clash", "sing-box", "Xray"]) {
    const { body, skipped } = format(state, sub, f);
    assert.equal(skipped, 0);
    assert.match(body, /日本自动/);
    assert.doesNotMatch(body, /美国自动/);
    assert.match(body, /故障转移/);
    if (f === "Mihomo / Clash") {
      const cfg = parse(body);
      assert.equal(cfg.proxies[0].servername, "test.example");
      assert.equal(
        cfg["proxy-groups"].find((g) => g.name === "故障转移").type,
        "fallback",
      );
      assert.deepEqual(
        cfg["proxy-groups"].find((g) => g.name === "香港自动").proxies,
        ["香港01", "香港03"],
      );
    }
    assert.doesNotMatch(
      format(state, { ...sub, autoTest: false }, f).body,
      /自动|故障转移|observatory|generate_204/,
    );
  }
});
test("Xray XHTTP + Reality aliases and HY2 certificate pin protection", () => {
  const { state, sub } = setup();
  state.nodes = parseFeed(
    "vless://" +
      crypto.randomUUID() +
      "@example.org:443?type=xhttp&path=%2Fedge&security=reality&publicKey=" +
      "A".repeat(43) +
      "&shortId=01&spiderX=%2Ftest&serverName=example.org#HK01",
    "a",
  ).nodes;
  const x = JSON.parse(format(state, sub, "Xray").body).outbounds[0]
    .streamSettings;
  assert.equal(x.realitySettings.spiderX, "/test");
  assert.equal(x.xhttpSettings.path, "/edge");
  const pin = "ab".repeat(32);
  state.nodes = parseFeed(
    "hy2://pwd@example.org:443?pinSHA256=" + pin,
    "a",
  ).nodes;
  const y = format(state, sub, "Mihomo / Clash").body;
  assert.equal(parse(y).proxies[0].fingerprint, pin);
  assert.match(parseFeed(y, "a").nodes[0].url, /pinSHA256=/);
  const sbResult = format(state, sub, "sing-box");
  const sb = JSON.parse(sbResult.body).outbounds.find(
    (x) => x.type === "hysteria2",
  );
  assert.deepEqual(sb.tls.certificate_sha256, [Buffer.from(pin, "hex").toString("base64")]);
  assert.equal(sb.tls.insecure, undefined);
  assert.match(parseFeed(sbResult.body, "a").nodes[0].url, new RegExp("pinSHA256=" + pin));
  state.nodes = parseFeed("hy2://pwd@example.org:443?insecure=1&pinSHA256=" + pin, "a").nodes;
  const pinned = JSON.parse(format(state, sub, "sing-box").body).outbounds.find(out => out.type === "hysteria2");
  assert.equal(pinned.tls.insecure, undefined);
  assert.equal(parse(format(state, sub, "Mihomo / Clash").body).proxies[0]["skip-cert-verify"], undefined);
  const xr = JSON.parse(format(state, sub, "Xray").body).outbounds[0]
    .streamSettings.tlsSettings;
  assert.equal(xr.pinnedPeerCertSha256, pin);
  const stash = parse(format(state, sub, "Stash").body).proxies[0];
  assert.equal(stash["server-cert-fingerprint"], pin);

  state.nodes = parseFeed("hy2://pwd@example.org:443?sni=example.org", "a").nodes;
  const unpinned = JSON.parse(format(state, sub, "sing-box").body).outbounds.find(out => out.type === "hysteria2");
  assert.deepEqual(unpinned.tls, { enabled: true, server_name: "example.org" });
});
test("VLESS compatibility fields and TLS pins map across exporters", () => {
  const { state, sub } = setup();
  const pin = "ab".repeat(32);
  const ech = "A".repeat(32);
  const base =
    "vless://" +
    crypto.randomUUID() +
    "@example.org:443?type=ws&security=tls&encryption=none&sni=example.org&fp=chrome&host=edge.example.org&path=%2Fws&headerType=none&quicSecurity=none&key=&pcs=" +
    pin +
    "&vcn=verify.example.org";
  state.nodes = parseFeed(base + "&ech=" + ech, "a").nodes;
  const clash = parse(format(state, sub, "Mihomo / Clash").body).proxies[0];
  assert.equal(clash.fingerprint, pin);
  assert.equal(clash["name-cert-verify"], "verify.example.org");
  assert.equal(clash["ech-opts"].config, ech);
  const stashState = {
    ...state,
    nodes: parseFeed(
      base.replace(/&vcn=[^&]+/, "") + "&ech=" + ech,
      "a",
    ).nodes,
  };
  const stash = parse(format(stashState, sub, "Stash").body).proxies[0];
  assert.equal(stash["server-cert-fingerprint"], pin);
  assert.equal(stash["ech-opts"].config, ech);
  const xr = JSON.parse(format(state, sub, "Xray").body).outbounds[0]
    .streamSettings.tlsSettings;
  assert.equal(xr.pinnedPeerCertSha256, pin);
  assert.equal(xr.verifyPeerCertByName, "verify.example.org");
  assert.equal(xr.echConfigList, ech);
  const withName = {
    ...state,
    nodes: parseFeed(base + "&ech=" + ech, "a").nodes,
  };
  const surge = format(withName, sub, "Surge").body;
  assert.match(surge, new RegExp("server-cert-fingerprint-sha256=" + pin));
  assert.match(surge, /server-cert-verify-name=verify\.example\.org/);
  assert.match(surge, /client-fingerprint=chromium-155/);
  assert.match(surge, new RegExp("ech-config=" + ech));
  const sbResult = format(state, sub, "sing-box");
  assert.equal(sbResult.exported, 1);
  assert.match(sbResult.warnings.join(" "), /已忽略安全相关字段/);
  assert.ok(
    sbResult.ignored.some((x) => x.field === "vcn" && x.security),
  );
  assert.ok(
    sbResult.ignored.some((x) => x.field === "ech" && x.security),
  );
  const plain = {
    ...state,
    nodes: parseFeed(base.split("&vcn=")[0], "a").nodes,
  };
  const plainResult = format(plain, sub, "sing-box");
  assert.doesNotMatch(plainResult.body, /certificate_sha256/);
  const sb = JSON.parse(plainResult.body).outbounds.find(
    (x) => x.type === "vless",
  );
  assert.equal(sb.tls.certificate_sha256, undefined);
  assert.ok(
    plainResult.ignored.some((x) => x.field === "证书指纹" && x.security),
  );
  assert.match(plainResult.warnings.join(" "), /已忽略安全相关字段/);
  assert.match(
    format(plain, sub, "Loon").body,
    new RegExp("tls-cert-sha256=" + pin),
  );
  assert.match(format(plain, sub, "Loon").body, /tls-profile=chrome/);
  const qxPlain = {
    ...plain,
    nodes: parseFeed(
      base.split("&vcn=")[0].replace("&host=edge.example.org", ""),
      "a",
    ).nodes,
  };
  assert.match(
    format(qxPlain, sub, "Quantumult X").body,
    new RegExp("tls-cert-sha256=" + pin),
  );
  assert.match(
    format(qxPlain, sub, "Quantumult X").body,
    /tls-verification=true/,
  );
  assert.throws(
    () => parseNode(base.replace(pin, "xyz")),
    /证书指纹格式无效/,
  );
});
test("production node mix exports with graceful field handling", () => {
  const { state, sub } = setup();
  const pin = "ab".repeat(32);
  const uuid = crypto.randomUUID();
  state.nodes = parseFeed(
    [
      "vless://" +
        uuid +
        "@r.example.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.org&fp=chrome&pbk=" +
        "A".repeat(43) +
        "&sid=01234567&type=tcp&headerType=none&quicSecurity=none#R",
      "vless://" +
        uuid +
        "@w.example.org:443?encryption=none&security=tls&sni=w.example.org&fp=chrome&host=w.example.org&path=%2Fws&type=ws#W",
      "vless://" +
        uuid +
        "@t.example.org:443?encryption=none&security=tls&sni=t.example.org&fp=chrome&type=tcp#T",
      "hy2://pwd@h.example.org:443?mport=20000-20010&hopInterval=30&up=100&down=200&sni=h.example.org&insecure=1&pinSHA256=" +
        pin +
        "#H",
      "trojan://pwd@tr.example.org:443?sni=tr.example.org&type=tcp#Trojan",
    ].join("\n"),
    "a",
  ).nodes;
  sub.ids = state.nodes.map((n) => n.uid);
  sub.filterAds = false;
  const run = (fmt) => format(state, sub, fmt);
  for (const fmt of [
    "URI",
    "Base64",
    "Mihomo / Clash",
    "sing-box",
    "Xray",
  ]) {
    const r = run(fmt);
    assert.equal(r.exported, 5, fmt);
    assert.equal(r.skipped, 0, fmt);
    assert.doesNotMatch(r.warnings.join(" "), /未映射参数|参数组合不兼容/, fmt);
  }
  const stash = run("Stash");
  assert.equal(stash.exported, 5);
  const stashProxies = parse(stash.body).proxies;
  assert.ok(stashProxies.find((p) => p.name === "R")["reality-opts"]);
  const stashHy = stashProxies.find((p) => p.name === "H");
  assert.equal(stashHy.auth, "pwd");
  assert.equal(stashHy["up-speed"], 100);
  assert.equal(stashHy["down-speed"], 200);
  assert.equal(stashHy["server-cert-fingerprint"], pin);
  const surge = run("Surge");
  assert.equal(surge.exported, 5);
  assert.match(surge.body, /reality-public-key=/);
  assert.match(surge.body, /port-hopping="20000-20010"/);
  assert.match(surge.body, /server-cert-fingerprint-sha256=/);
  assert.doesNotMatch(surge.warnings.join(" "), /参数组合不兼容/);
  const loon = run("Loon");
  assert.equal(loon.exported, 5);
  assert.match(loon.body, /public-key="/);
  assert.match(loon.body, /short-id=01234567/);
  assert.match(loon.body, /server-ports="20000-20010"/);
  assert.match(loon.body, /tls-cert-sha256=/);
  assert.doesNotMatch(loon.warnings.join(" "), /参数组合不兼容/);
  const qx = run("Quantumult X");
  assert.equal(qx.exported, 4);
  assert.equal(qx.skipped, 1);
  assert.match(qx.body, /reality-base64-pubkey=/);
  assert.match(qx.warnings.join(" "), /Quantumult X 不支持协议 Hysteria2/);
  assert.doesNotMatch(qx.warnings.join(" "), /参数组合不兼容/);
  const rocket = run("Shadowrocket");
  assert.equal(rocket.exported, 5);
  assert.match(rocket.body, /pbk=/);
  assert.match(rocket.body, /sid=01234567/);
  assert.match(rocket.body, /hysteria2/);
  assert.match(rocket.body, /auth=pwd/);
  assert.match(rocket.warnings.join(" "), /已忽略安全相关字段/);
  assert.ok(
    rocket.ignored.some((x) => x.security && x.field === "证书指纹"),
  );
  assert.doesNotMatch(rocket.warnings.join(" "), /参数组合不兼容/);
});
test("Xray gRPC mode and authority map without unmapped parameters", () => {
  const { state, sub } = setup();
  const url =
    "vless://" +
    crypto.randomUUID() +
    "@example.org:443?type=grpc&security=tls&sni=example.org&serviceName=svc&mode=multi&authority=grpc.example.org&quicSecurity=none#g";
  state.nodes = parseFeed(url, "a").nodes;
  const out = JSON.parse(format(state, sub, "Xray").body).outbounds[0]
    .streamSettings;
  assert.equal(out.grpcSettings.serviceName, "svc");
  assert.equal(out.grpcSettings.multiMode, true);
  assert.equal(out.grpcSettings.authority, "grpc.example.org");
  const clashResult = format(state, sub, "Mihomo / Clash");
  assert.equal(clashResult.exported, 1);
  assert.match(clashResult.warnings.join(" "), /已忽略当前客户端不支持的字段/);
  assert.ok(
    clashResult.ignored.some((x) => x.field === "gRPC multi"),
  );
  assert.ok(clashResult.ignored.some((x) => x.field === "authority"));
});
test("Mihomo export includes localhost runtime defaults without a controller", () => {
  const { state, sub } = setup();
  const cfg = parse(format(state, sub, "Mihomo / Clash").body);
  assert.equal(cfg["mixed-port"], 7890);
  assert.equal(cfg["allow-lan"], false);
  assert.equal(cfg.mode, "rule");
  assert.equal(cfg["log-level"], "info");
  assert.equal(cfg["external-controller"], undefined);
  const stash = parse(format(state, sub, "Stash").body);
  assert.equal(stash["mixed-port"], undefined);
  assert.equal(stash.mode, undefined);
});
test("sing-box export uses default smart routing when rules are stored for another format", () => {
  const { state, sub } = setup();
  sub.rule = "智能分流";
  sub.id = crypto.randomUUID();
  sub.fmt = "Mihomo / Clash";
  sub.external = [
    { id: "smart-Mihomo / Clash-ChatGPT", target: "代理", policy: "代理" },
  ];
  state.catalog = [
    {
      id: "smart-Mihomo / Clash-ChatGPT",
      group: "ChatGPT",
      fmt: "Mihomo / Clash",
      content: "payload:\n  - DOMAIN-SUFFIX,chatgpt.com",
      kind: "智能分流",
      policy: "代理",
    },
    {
      id: "smart-sing-box-ChatGPT",
      group: "ChatGPT",
      fmt: "sing-box",
      content: JSON.stringify({
        version: 1,
        rules: [{ domain_suffix: ["chatgpt.com"] }],
      }),
      kind: "智能分流",
      policy: "代理",
    },
  ];
  const out = JSON.parse(format(state, sub, "sing-box").body);
  assert.ok(
    out.outbounds.some(
      (x) => x.tag === "聊天助手 · ChatGPT" && x.type === "selector",
    ),
  );
  assert.ok(
    out.route.rules.some(
      (r) =>
        r.domain_suffix?.includes("chatgpt.com") &&
        r.outbound === "聊天助手 · ChatGPT",
    ),
  );
  assert.equal(out.route.final, "节点选择");
});
test("region policy keeps its scope after turning off probes", () => {
  const { state, sub } = setup();
  state.nodes = parseFeed(
    raw.replace("Test", "日本01") +
      "\n" +
      raw.replace("Test", "HK02").replace("pwd", "pwd2"),
    "a",
  ).nodes;
  for (const fmt of ["Mihomo / Clash", "sing-box", "Xray"]) {
    state.catalog = [
      { id: "local", fmt, content: "DOMAIN,example.org", kind: "LIST" },
    ];
    sub.external = [{ id: "local", target: "auto:香港自动" }];
    const on = format(state, sub, fmt).body,
      off = format(state, { ...sub, autoTest: false }, fmt).body;
    assert.match(on, /香港自动/);
    assert.doesNotMatch(off, /自动|generate_204/);
    if (fmt === "Xray")
      assert.match(JSON.parse(off).routing.rules[0].outboundTag, /HK02/);
    else if (fmt === "sing-box")
      assert.equal(JSON.parse(off).route.rules.find(rule => rule.action === "route").outbound, "HK02");
    else assert.equal(parse(off).rules[0], "DOMAIN,example.org,HK02");
  }
});

import {
  isSubscriptionURL,
  sourceURL,
  importMessage,
  validate,
} from "./state.mjs";
const hyNode = {
  name: "香港 A",
  type: "hysteria2",
  server: "a.example.org",
  port: 443,
  password: "p:+@#",
  ports: "3000-3020,4000",
  "hop-interval": 20,
  sni: "example.org",
  alpn: ["h3"],
};
const vlNode = {
  name: "东京 B",
  type: "vless",
  server: "b.example.org",
  port: 443,
  uuid: crypto.randomUUID(),
  network: "tcp",
  flow: "xtls-rprx-vision",
  tls: true,
  servername: "example.org",
  "packet-encoding": "xudp",
  "client-fingerprint": "chrome",
  "reality-opts": {
    "public-key": "A".repeat(43),
    "short-id": "0000000000000001",
    "support-x25519mlkem768": true,
  },
};
const airport = () => ({
  url: "https://feed.example.org:18443/profile",
  name: "source",
  enabled: true,
  cycle: "跟随全局",
  ua: "自动识别",
});
test("HTTPS custom port, Mihomo profile, same-origin HTTP provider, all three native round trips", async () => {
  const { env, state, sub } = setup(),
    a = airport();
  state.sources = [a];
  const paths = [];
  const feed = async (u, init) => {
    assert.equal(init.redirect, "manual");
    assert.equal(u.origin, "https://feed.example.org:18443");
    paths.push(u.pathname);
    return new Response(
      u.pathname === "/profile"
        ? "proxy-providers:\n  main:\n    type: http\n    url: /feed\n    path: ./provider.yaml\nproxy-groups: []"
        : "proxies: " + JSON.stringify([hyNode, vlNode]),
    );
  };
  await pull(state, a, env, feed);
  validate(state);
  assert.deepEqual(paths, ["/profile", "/feed"]);
  assert.deepEqual(
    state.nodes.map((n) => n.type),
    ["HYSTERIA2", "VLESS"],
  );
  assert.equal(a.skipped, 0);
  const ids = state.nodes.map((n) => n.uid);
  await pull(state, a, env, feed);
  assert.deepEqual(
    state.nodes.map((n) => n.uid),
    ids,
  );
  for (const f of ["Mihomo / Clash", "sing-box", "Xray"]) {
    const r = format(state, sub, f);
    assert.equal(r.skipped, 0);
    if (f === "Mihomo / Clash")
      assert.equal(
        parse(r.body).proxies[1]["reality-opts"]["support-x25519mlkem768"],
        true,
      );
    else assert.ok(r.warnings.length);
    const imported = parseFeed(r.body, "source");
    assert.equal(imported.nodes.length, 2);
    assert.equal(imported.skipped, 0);
    const [hy, vl] = imported.nodes.map((n) => parseNode(n.url));
    assert.equal(hy.password, hyNode.password);
    assert.match(Object.fromEntries(hy.params).ports || hy.port, /3000-3020/);
    assert.equal(
      Object.fromEntries(vl.params).sid,
      vlNode["reality-opts"]["short-id"],
    );
    assert.equal(vl.user, vlNode.uuid);
  }
});
test("provider constraints, malformed responses and partial failures preserve existing nodes", async () => {
  const { env, state } = setup(),
    a = airport(),
    prev = structuredClone(state.nodes);
  for (const ref of [
    "https://foreign.example.org/feed",
    "https://feed.example.org/feed",
    "http://feed.example.org:18443/feed",
    "/profile",
    "https://127.0.0.1/feed",
  ]) {
    let hits = 0;
    await assert.rejects(
      pull(state, a, env, async () => {
        hits++;
        return new Response(
          JSON.stringify({
            "proxy-providers": { x: { type: "http", url: ref } },
          }),
        );
      }),
    );
    assert.equal(hits, 1);
  }
  for (const content of [
    "",
    "<html>sign in</html>",
    "proxies: [",
    "trojan://x@a.example:443\nbad node",
    "proxy-providers: {x: {type: http, url: /nested}}",
  ]) {
    await assert.rejects(
      pull(state, a, env, async () => new Response(content)),
    );
    assert.deepEqual(state.nodes, prev);
  }
  assert.throws(() => sourceURL("https://feed.example.org:18443/rule"));
  assert.throws(() => sourceURL("https://feed.example.org:22/profile", true));
  assert.ok(isSubscriptionURL(a.url));
  assert.ok(!isSubscriptionURL("https://user:pwd@a.example.org:443"));
  assert.doesNotMatch(importMessage(new Error("private payload")), /private/);
});
test("YAML lists, inline providers, JSON arrays, Base64 and URI separators do not split HY2 ranges", () => {
  const nodes = [hyNode, vlNode],
    urls = ["hy2://abc@example.org:443,5000-5020?hopInterval=30#HK 1", raw];
  for (const text of [
    "\ufeff" + nodes.map((p) => "- " + JSON.stringify(p)).join("\n"),
    JSON.stringify({
      "proxy-providers": { test: { type: "inline", payload: nodes } },
    }),
    JSON.stringify({ data: { nodes } }),
    JSON.stringify(urls),
    b64(bytes(JSON.stringify(nodes))),
    b64(bytes(urls.join("\r\n")))
      .replace(/=/g, "")
      .replaceAll("+", "-")
      .replaceAll("/", "_"),
    ...["\n", " ", "; ", ",", "\t", "，"].map((d) => urls.join(d)),
  ]) {
    const result = parseFeed(text, "source");
    assert.equal(result.nodes.length, 2);
    assert.equal(result.skipped, 0);
  }
  const v = {
    v: 2,
    type: "none",
    add: "example.org",
    id: vlNode.uuid,
    port: "443",
    ps: "VM",
  };
  assert.equal(parseFeed(JSON.stringify(v), "test").nodes[0].type, "VMESS");
  assert.throws(
    () =>
      parseFeed(
        "proxy-providers: {a: {type: http, url: https://example.org/sub}}",
        "test",
      ),
    /provider/,
  );
});
test("Xray vnext users, servers, sing-box selector exclusions and inbound isolation", () => {
  const users = [{ id: crypto.randomUUID() }, { id: crypto.randomUUID() }];
  const x = {
    inbounds: [
      {
        protocol: "trojan",
        settings: { address: "localhost", port: 443, password: "local" },
      },
    ],
    outbounds: [
      {
        protocol: "vless",
        settings: { vnext: [{ address: "example.org", port: 443, users }] },
        streamSettings: {
          network: "ws",
          security: "tls",
          tlsSettings: { serverName: "example.org" },
          wsSettings: {
            path: "/a?ed=2",
            headers: { Host: "origin.example.org" },
          },
        },
      },
      {
        protocol: "trojan",
        settings: {
          servers: [{ address: "a.example.org", port: 443, password: "p#1" }],
        },
      },
      { protocol: "freedom" },
      { type: "selector", tag: "select", outbounds: ["abc", "def"] },
    ],
  };
  const r = parseFeed(JSON.stringify(x), "test");
  assert.equal(r.nodes.length, 3);
  assert.equal(r.skipped, 0);
  assert.deepEqual(
    r.nodes.slice(0, 2).map((n) => parseNode(n.url).user),
    users.map((u) => u.id),
  );
  assert.equal(
    Object.fromEntries(parseNode(r.nodes[0].url).params).path,
    "/a?ed=2",
  );
  assert.equal(parseNode(r.nodes[2].url).password, "p#1");
});

import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { rollup } from "@rollup/wasm-node";
import { nodeResolve } from "@rollup/plugin-node-resolve";
import workerd from "workerd";
import { config } from "./release.mjs";

test("workerd fetches profile and provider without following redirects", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sublite-test-"));
  const date = config({}).compatibility_date;
  try {
    const bundle = await rollup({
      input: "state.mjs",
      plugins: [nodeResolve({ browser: true })],
    });
    try {
      await bundle.write({ file: join(dir, "state.js"), format: "es" });
    } finally {
      await bundle.close();
    }
    writeFileSync(
      join(dir, "test.js"),
      `
 import {pull} from './state.js'
 export default {async test(){
 const s={nodes:[]},a={url:'https://feed.example.org:18443/profile',name:'test',ua:'自动识别'}
 await pull(s,a,{})
 if(s.nodes.length!==2)throw Error("expected two nodes")
 a.url='https://feed.example.org:18443/redirect'
 try{await pull(s,a,{})}catch(e){if(e.message==='redirect'&&s.nodes.length===2)return;throw e}
 throw Error("unexpected redirect")
 }}`,
    );
    writeFileSync(
      join(dir, "origin.js"),
      `
 export default {fetch(req){
 const u=new URL(req.url)
 if(u.port!=='18443')return new Response(null,{status:400})
 if(u.pathname==='/profile')return new Response('proxy-providers: {main: {type: http, url: /nodes}}')
 if(u.pathname==='/nodes')return Response.json({proxies:${JSON.stringify([hyNode, vlNode])}})
 return Response.redirect(u.origin+'/nodes',302)
 }}`,
    );
    writeFileSync(
      join(dir, "config.capnp"),
      `
 using Workerd = import "/workerd/workerd.capnp";
 const config :Workerd.Config = (services = [
 (name="test",worker=(compatibilityDate="${date}",globalOutbound="origin",modules=[
 (name="test.js",esModule=embed "test.js"),(name="state.js",esModule=embed "state.js")])),
 (name="origin",worker=(compatibilityDate="${date}",modules=[(name="origin.js",esModule=embed "origin.js")]))
 ]);`,
    );
    execFileSync(workerd.default ?? workerd, ["test", "config.capnp"], {
      cwd: dir,
      timeout: 15000,
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

import { mergeFeed, nextUpdate } from "./state.mjs";
import { scheduledUpdate } from "./api.mjs";
import { browserReader } from "./reader.mjs";

function deviceSource() {
  return {
    name: "source", enabled: true, cycle: "跟随全局", mode: "browser",
    url: "https://feed.example.org/list?secret=dummy", ua: "自动识别",
  };
}
function panelPost(env, action, input) {
  const origin = "https://" + env.PANEL_HOST;
  return api(new Request(origin + "/api/" + action, {
    method: "POST", body: JSON.stringify(input),
    headers: { origin, "Content-Type": "application/json",
      "Sec-Fetch-Site": "same-origin", "X-SubLite-UI": "1" },
  }), env);
}
test("legacy, browser and manual sources use separate schedules", async () => {
  const { state, env } = setup();
  const now = Date.UTC(2026, 0, 2, 5);
  const a = deviceSource();
  const manual = { ...a, mode: "manual", name: "manual", url: "" };
  state.sources.push(a, manual);
  validate(state);
  assert.equal(due(state, { ...a, mode: undefined }, now), true);
  assert.equal(due(state, a, now), false);
  assert.equal(nextUpdate(state, manual, now), Infinity);
  assert.equal(nextUpdate(state, a, now), now - 3600000);
  a.lastTry = now;
  assert.equal(nextUpdate(state, a, now), now + 23 * 3600000);
  a.lastTry = 1;
  await save(env, state, 0, "save");
  await scheduledUpdate(env, now);
  assert.equal((await load(env)).revision, 1);
  assert.equal((await panelPost(env, "refresh", { revision: 1 })).status, 422);
  assert.equal((await load(env)).revision, 1);
});

test("two administrators compete for one browser update without duplicate pulls", async () => {
  const { state, env } = setup();
  state.sources.push(deviceSource());
  await save(env, state, 0, "save");
  const claim = async revision =>
    (await panelPost(env, "browser-claim", { index: 0, revision })).json();
  const claims = await Promise.all([claim(1), claim(1)]);
  assert.equal(claims.filter(r => r.claimed).length, 1);
  assert.equal(claims.find(r => !r.claimed).revision, 2);
  assert.equal((await claim(2)).claimed, false);
});

test("reader is restricted to one origin, same-origin worker and current revision", async () => {
  const { state, env } = setup();
  state.sources.push(deviceSource());
  await save(env, state, 0, "save");
  const url = new URL("https://panel.example.com/browser-reader.js?index=0&rev=1");
  const req = new Request(url, { headers: {
    "Sec-Fetch-Dest": "worker", "Sec-Fetch-Site": "same-origin",
  } });
  assert.equal((await browserReader(env, url, new Request(url))).status, 403);
  const res = await browserReader(env, url, req);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Security-Policy"),
    "default-src 'none'; connect-src https://feed.example.org");
  assert.doesNotMatch(await res.text(), /secret|dummy/);
  url.searchParams.set("rev","0");
  assert.equal((await browserReader(env, url, req)).status, 403);
});

test("manual replacement keeps stable IDs and guards against accidental mass removal", () => {
  const { state } = setup();
  const a = deviceSource();
  const input = [raw, ...[1,2,3].map(i=>"trojan://demo@n"+i+".example.org:443")].join("\n");
  const uid = state.nodes[0].uid;
  mergeFeed(state, a, parseFeed(input, a.name));
  const before = JSON.stringify(state);
  assert.throws(() => mergeFeed(state, a, parseFeed(raw, a.name)), /drop/);
  assert.equal(JSON.stringify(state), before);
  mergeFeed(state, a, parseFeed(raw, a.name), true);
  assert.equal(state.nodes[0].uid, uid);
});

test("an interrupted browser refresh becomes eligible again when its lease expires", () => {
  const { state } = setup();
  const now = Date.UTC(2026, 3, 1, 6);
  const a = { ...deviceSource(), claimUntil: now + 90000 };
  assert.ok(nextUpdate(state, a, now) > now);
  assert.ok(nextUpdate(state, a, now + 91000) <= now);
  a.enabled = false;
  assert.equal(nextUpdate(state, a, now + 91000), Infinity);
});
