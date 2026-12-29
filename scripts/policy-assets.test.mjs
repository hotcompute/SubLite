import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { policyServices } from "../policy.mjs";

test("policy assets preserve exact rules and selective includes in every native rule dialect", () => {
  const directory = mkdtempSync(join(tmpdir(), "sublite-policy-"));
  try {
    const upstream = join(directory, "upstream");
    const data = join(upstream, "data");
    const output = join(directory, "output");
    mkdirSync(data, { recursive: true });
    writeFileSync(join(upstream, "LICENSE"), "fixture\n");
    writeFileSync(join(data, "shared"), "full:exact.example\nsuffix.example\nchina-excluded.example @!cn\nregional.example @cn\n");
    writeFileSync(join(upstream, "cncidr.txt"), 'payload:\n  - "192.0.2.0/24"\n  - "2001:db8::/32"\n');
    for (const service of policyServices) {
      for (const entry of service.entries) {
        writeFileSync(join(data, entry), [
          "include:shared @-!cn", "full:video.example", "site1.example", "site2.example",
          "site3.example", "regexp:^discard", "ads.example @ads", "",
        ].join("\n"));
      }
    }
    const git = (...args) => execFileSync("git", ["-C", upstream, ...args], { stdio: "ignore" });
    git("init", "-q");
    git("add", ".");
    git("-c", "user.email=fixtures@example.org", "-c", "user.name=Fixtures", "commit", "-qm", "Seed");
    execFileSync(process.execPath, [fileURLToPath(new URL("build-policy-rules.mjs", import.meta.url)),
      upstream, output, upstream, join(upstream, "LICENSE")]);
    const read = name => readFileSync(join(output, "v1", name), "utf8");
    const manifest = JSON.parse(read("manifest.json"));
    assert.equal(manifest.coverage.ai.exact, 2);
    assert.ok(manifest.coverage.ai.unsupported > 0);
    assert.match(read("ai.yaml"), /DOMAIN,exact\.example/);
    assert.match(read("ai.list"), /DOMAIN-SUFFIX,suffix\.example/);
    assert.match(read("ai.qx.list"), /host,exact\.example,direct/);
    assert.doesNotMatch(read("ai.list"), /regional|discard|ads\.example|china-excluded/);
    assert.match(read("china.list"), /regional\.example/);
    assert.doesNotMatch(read("china.list"), /china-excluded/);
    assert.match(read("china.list"), /IP-CIDR,192\.0\.2\.0\/24/);
    assert.match(read("china.qx.list"), /ip-cidr,192\.0\.2\.0\/24,direct/);
    assert.match(read("china.list"), /IP-CIDR6,2001:db8::\/32/);
    assert.match(read("china.qx.list"), /ip6-cidr,2001:db8::\/32,direct/);
    assert.deepEqual(JSON.parse(read("china.json")).rules[1], { ip_cidr: ["192.0.2.0/24", "2001:db8::/32"] });
    const sing = JSON.parse(read("ai.json")).rules[0];
    assert.ok(sing.domain.includes("exact.example"));
    assert.ok(sing.domain_suffix.includes("suffix.example"));
    for (const [name, digest] of Object.entries(manifest.sha256))
      assert.equal(createHash("sha256").update(read(name)).digest("hex"), digest);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

if (process.env.SUBLITE_POLICY_ASSETS) {
  test("prepared assets have every dialect and the checksum in the update manifest", () => {
    const dir = process.env.SUBLITE_POLICY_ASSETS;
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    assert.equal(manifest.version, 1);
    assert.equal(manifest.sources.length, 2);
    assert.ok(manifest.coverage.china.ipCIDRs > 100);
    for (const service of policyServices) {
      for (const suffix of [".yaml", ".json", ".list", ".qx.list"])
        assert.match(manifest.sha256[service.id + suffix], /^[a-f0-9]{64}$/);
    }
    for (const [name, digest] of Object.entries(manifest.sha256))
      assert.equal(createHash("sha256").update(readFileSync(join(dir, name))).digest("hex"), digest);
  });
}
