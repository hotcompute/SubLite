#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

source_dir=${1:?Missing verified policy output directory}
: "${R2_ENDPOINT:?Missing R2 API endpoint}" "${R2_BUCKET:?Missing R2 bucket}"
: "${PUBLIC_URL:?Missing R2 mirror URL}" "${AWS_ACCESS_KEY_ID:?Missing R2 access key}"
: "${AWS_SECRET_ACCESS_KEY:?Missing R2 secret key}"

[[ "$R2_ENDPOINT" =~ ^https://[a-f0-9]{32}([.](eu|fedramp))?[.]r2[.]cloudflarestorage[.]com/?$ ]]
[[ "$R2_BUCKET" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ ]]
[[ "$PUBLIC_URL" =~ ^https://[a-zA-Z0-9.-]+/v1/?$ ]]
prefix="s3://$R2_BUCKET/v1"
latest_url=${PUBLIC_URL%/}
version=$(sha256sum "$source_dir/manifest.json" | cut -d ' ' -f 1)
[[ "$version" =~ ^[a-f0-9]{64}$ ]]

# Verify that only the licensed build outputs are copied to this public bucket.
node --input-type=module - "$source_dir" <<'JS'
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
const dir = process.argv[2];
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const names = Object.keys(manifest.sha256);
if (!names.length || readdirSync(dir).sort().join() !== [...names, "manifest.json"].sort().join())
  throw Error("Unexpected files in public rule output");
for (const [name, digest] of Object.entries(manifest.sha256)) {
  if (!/^(?:(?:ai|netflix|media|social|developer|china)\.(?:yaml|json|(?:qx\.)?list)|LICENSE-(?:v2fly|Loyalsoldier)\.txt)$/.test(name))
    throw Error("Unexpected public rule filename");
  if (createHash("sha256").update(readFileSync(join(dir, name))).digest("hex") !== digest)
    throw Error("Public rule digest mismatch");
}
JS

publish() {
  aws --endpoint-url "$R2_ENDPOINT" s3 cp "$source_dir/" "$1/" --recursive \
    --exclude 'manifest.json' --cache-control "$2" --only-show-errors
  aws --endpoint-url "$R2_ENDPOINT" s3 cp "$source_dir/manifest.json" "$1/manifest.json" \
    --content-type application/json --cache-control "$2" --only-show-errors
}
publish "$prefix/releases/$version" "public, max-age=31536000, immutable"
published=$(curl --fail --silent --show-error --max-time 20 \
  "$latest_url/releases/$version/manifest.json" | sha256sum | cut -d ' ' -f 1)
[[ "$published" == "$version" ]]
publish "$prefix" "public, max-age=300"
