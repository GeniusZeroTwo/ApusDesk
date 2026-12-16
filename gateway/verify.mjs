import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { filesFor } from "./worker.mjs";

const [base, releasePath, manifestPath] = process.argv.slice(2);
const release = JSON.parse(await readFile(releasePath, "utf8"));
const raw = await readFile(manifestPath);
const manifest = JSON.parse(raw);
assert.equal(release.tag_name, `v${manifest.version}`);

async function get(path, status, headers = {}) {
  // A newly provisioned Pages preview can take a few seconds to propagate.
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(new URL(path, base), {
        redirect: "error", headers, signal: AbortSignal.timeout(120_000),
      });
      if (response.status === status) return response;
      await response.body?.cancel();
      throw new Error(`${path}: HTTP ${response.status}, expected ${status}`);
    } catch (err) {
      if (attempt >= 3) throw err;
      await delay(2000 * (attempt + 1));
    }
  }
}

assert.deepEqual(Buffer.from(await (await get("/latest.json", 200)).arrayBuffer()), raw);
for (const name of filesFor(manifest.version)) {
  const asset = release.assets.find(asset => asset.name === name);
  assert.ok(asset, `Missing GitHub asset: ${name}`);
  const path = `/releases/${release.tag_name}/${name}`;
  const response = await get(path, 200);
  const hash = createHash("sha256");
  let size = 0;
  for await (const chunk of response.body) {
    hash.update(chunk);
    size += chunk.length;
  }
  const digest = hash.digest("hex");
  assert.equal(size, asset.size);
  assert.equal(`sha256:${digest}`, asset.digest);
  const signed = Object.values(manifest.platforms).find(p => p.artifact === name);
  if (signed) {
    assert.equal(size, signed.size);
    assert.equal(digest, signed.sha256);
  }
  if (name === "ApusDesk.exe") {
    const partial = await get(path, 206, { Range: "bytes=0-1" });
    assert.equal(partial.headers.get("Content-Range"), `bytes 0-1/${size}`);
    assert.equal(await partial.text(), "MZ");
  }
  console.log(`${name}: ${size} bytes, SHA-256 ${digest}`);
}
