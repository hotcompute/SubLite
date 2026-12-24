import { rollup } from "@rollup/wasm-node";
import { nodeResolve } from "@rollup/plugin-node-resolve";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";

const browser = await rollup({
  input: "browser.mjs",
  plugins: [nodeResolve({ browser: true })],
});
const { output } = await browser.generate({
  format: "iife",
  name: "SubLiteCodec",
});
await browser.close();
const license = readFileSync("node_modules/yaml/LICENSE", "utf8");
const code =
  "/* yaml library\n" +
  license +
  "*/\n" +
  output[0].code.replace(/[ \t]+$/gm, "").replace(/<\/script/gi, "<\\/script");
const source = readFileSync("SubLite.html", "utf8")
  .replaceAll("\r\n", "\n")
  .replace(
    /\/\* codec-start \*\/[\s\S]*?\/\* codec-end \*\//,
    () => "/* codec-start */\n" + code + "/* codec-end */",
  );
const script = source.split("<script>")[1]?.split("</script>")[0];
if (!script) throw Error("Missing panel script");
const hash = createHash("sha256").update(script).digest("base64");
const html = source.replace(
  /script-src 'sha256-[^']+'/,
  "script-src 'sha256-" + hash + "'",
);
if (!html.includes("script-src 'sha256-" + hash + "'"))
  throw Error("Missing script policy");
if (html !== readFileSync("SubLite.html", "utf8"))
  writeFileSync("SubLite.html", html);
mkdirSync("public", { recursive: true });
const bundle = await rollup({
  input: "worker.mjs",
  plugins: [
    {
      name: "embed-panel",
      resolveId(id) {
        if (id === "virtual:panel") return id;
      },
      load(id) {
        if (id === "virtual:panel")
          return "export default " + JSON.stringify(html);
      },
    },
    nodeResolve({ browser: true }),
  ],
});
await bundle.write({ file: "public/bundle.mjs", format: "es" });
await bundle.close();
