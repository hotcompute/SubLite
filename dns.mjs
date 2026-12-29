export const defaultNodeDNS = ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"];
const webDNS = "https://1.1.1.1/dns-query";
export const localDomains = ["local", "localhost", "lan", "home.arpa"];
const domainName = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i;

export function normalizeNodeDNS(servers = []) {
  if (!Array.isArray(servers) || servers.length > 2) throw Error("dns");
  return [...new Set(servers.map(address => {
    if (typeof address !== "string" || address.length > 256 ||
        !/^https:\/\/[a-z0-9.-]+(?::[0-9]+)?\/[a-z0-9/_.-]+$/i.test(address))
      throw Error("dns");
    const url = new URL(address);
    if (!domainName.test(url.hostname) || url.pathname === "/") throw Error("dns");
    return url.href;
  }))];
}

const lookupName = host => host.toLowerCase().replace(/\.$/, "");
const isDomain = host => domainName.test(lookupName(host)) && /[a-z]/.test(lookupName(host).split(".").at(-1));

export function nodeDNSPolicies(sources, pairs) {
  const bySource = new Map(sources.filter(source => source.nodeDNS?.length).map(source => [source.name, normalizeNodeDNS(source.nodeDNS)]));
  const hosts = new Map();
  for (const { n, p } of pairs) {
    if (!isDomain(p.server)) continue;
    const overrides = bySource.get(n.src);
    const host = lookupName(p.server);
    if (overrides && !hosts.has(host)) hosts.set(host, overrides);
  }
  return { bySource, hosts };
}

export function clashDNS(fmt, policies, domestic, main) {
  const mihomo = fmt === "Mihomo / Clash";
  const directly = servers => mihomo ? servers.map(server => server + "#DIRECT") : servers;
  return {
    enable: true,
    "enhanced-mode": "redir-host",
    ...(!mihomo && { "follow-rule": true }),
    "default-nameserver": defaultNodeDNS,
    nameserver: [mihomo ? webDNS + "#" + main : webDNS],
    "nameserver-policy": {
      ...Object.fromEntries(localDomains.map(domain => ["+." + domain, "system"])),
      ...Object.fromEntries(domestic.map(domain => ["+." + domain, directly(defaultNodeDNS)])),
    },
    "proxy-server-nameserver": directly(defaultNodeDNS),
    ...(policies.hosts.size && {
      "proxy-server-nameserver-policy": Object.fromEntries([...policies.hosts].map(([host, servers]) => [host, directly(servers)])),
    }),
  };
}

function singHTTPS(address, tag, options = {}) {
  const url = new URL(address);
  return {
    type: "https", tag, server: url.hostname,
    ...(url.port && { server_port: Number(url.port) }),
    path: url.pathname, ...options,
  };
}

export function singDNS(policies, nodeHosts, domestic, main, loopbackPort) {
  const servers = defaultNodeDNS.map((address, index) => singHTTPS(address, "node-dns-" + (index + 1)));
  const tagByAddress = new Map(defaultNodeDNS.map((address, index) => [address, servers[index].tag]));
  const hostGroups = new Map();
  const defaults = defaultNodeDNS.map(address => tagByAddress.get(address));
  for (const [host, addresses] of policies.hosts) {
    const tags = addresses.map(address => {
      if (!tagByAddress.has(address)) {
        const tag = "airport-dns-" + (tagByAddress.size + 1);
        tagByAddress.set(address, tag);
        servers.push(singHTTPS(address, tag, isDomain(new URL(address).hostname) ? { domain_resolver: defaults.at(-1) } : {}));
      }
      return tagByAddress.get(address);
    });
    const key = tags.join(",");
    if (!hostGroups.has(key)) hostGroups.set(key, []);
    hostGroups.get(key).push(host);
  }
  function tryServers(match, tags) {
    return tags.flatMap((server, index) => index === tags.length - 1 ? [{ ...match, action: "route", server }] : [
      { ...match, action: "evaluate", server, timeout: "2s" },
      { ...match, match_response: true, ip_accept_any: true, action: "respond" },
    ]);
  }
  const directHosts = nodeHosts.filter(host => !policies.hosts.has(host));
  return {
    servers: [
      ...servers, { type: "local", tag: "system-dns" }, singHTTPS(webDNS, "web-dns", { detour: main }),
      { type: "udp", tag: "resolved-nodes", server: "127.0.0.1", server_port: loopbackPort },
    ],
    rules: [
      ...[...hostGroups].flatMap(([tags, domain]) => tryServers({ domain }, tags.split(","))),
      ...(directHosts.length ? tryServers({ domain: directHosts }, defaults) : []),
      { inbound: "node-dns-in", action: "route", server: defaults.at(-1) },
      { domain_suffix: localDomains, action: "route", server: "system-dns" },
      ...(domestic.length ? tryServers({ domain_suffix: domestic }, defaults) : []),
    ],
    final: "web-dns",
    strategy: "prefer_ipv4",
  };
}

export function inetDNS(fmt, policies, parser) {
  const [primary, secondary] = defaultNodeDNS;
  if (fmt === "Quantumult X") return [
    "[dns]", "doh-server = " + defaultNodeDNS.join(", "),
    ...localDomains.map(domain => "server = /*." + domain + "/system"),
    ...[...policies.hosts].flatMap(([host, servers]) => servers.map(server => "doh-server = /" + host + "/" + server)),
  ];
  const surge = fmt === "Surge";
  const hosts = [...policies.hosts].map(([host, servers]) => host + " = server:" + servers.join(","));
  return [
    "[General]",
    ...(parser ? ["resource-parser = " + parser] : []),
    ...(surge ? ["dns-server = system", "encrypted-dns-server = " + primary + ", " + secondary]
      : fmt === "Loon" ? ["dns-server = system", "doh-server = " + defaultNodeDNS.join(", ")]
      : ["dns-server = " + defaultNodeDNS.join(", "), "fallback-dns-server = system"]),
    "[Host]",
    ...localDomains.map(domain => "*." + domain + " = server:system"),
    ...(fmt !== "Loon" ? hosts : []),
  ];
}

export function appendLoonDNS(line, node, proxy, policies) {
  const servers = policies.bySource.get(node.src);
  return servers && isDomain(proxy.server) ? line + ',server-dns="' + servers.join(",") + '"' : line;
}

export function xrayDNS(policies) {
  const paths = new Map();
  for (const [domain, servers] of policies.hosts) {
    for (const server of servers) {
      if (!paths.has(server)) paths.set(server, []);
      paths.get(server).push("full:" + domain);
    }
  }
  const direct = address => address.replace(/^https:/, "https+local:");
  return {
    servers: [
      ...[...paths].map(([address, domains]) => ({ address: direct(address), domains, skipFallback: true })),
      { address: "localhost", domains: localDomains.map(domain => "domain:" + domain), skipFallback: true },
      ...defaultNodeDNS.map(direct),
    ],
  };
}

export function proxyDomainNames(pairs) {
  return [...new Set(pairs.map(({ p }) => lookupName(p.server)).filter(isDomain))];
}
