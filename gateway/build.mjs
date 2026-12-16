import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { filesFor, releases } from "./worker.mjs";

// Publish a small, atomic metadata snapshot. This keeps update checks off
// Workers quota and the last signed version live during a partial release.
const [manifestPath, output] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
const { version, platforms } = manifest;
const files = filesFor(version);
if (!files.length || !manifest.manifest_signature
    || platforms?.["windows-x64"]?.artifact !== files[1]
    || platforms?.["macos-arm64"]?.artifact !== files[3]) {
  throw new Error("Expected a signed dual-platform ApusDesk release");
}
const tag = `v${version}`;
const links = files.slice(0, -1).map(file =>
  `<li><a href="${releases}/download/${tag}/${file}">${file}</a> · <a href="/releases/${tag}/${file}">网关下载</a></li>`).join("\n");

await mkdir(output); // Refuse to deploy a directory containing stale binaries.
const worker = join(output, "_worker.js");
await mkdir(worker);
await copyFile(new URL("./worker.mjs", import.meta.url), join(worker, "worker.js"));
await writeFile(join(worker, "index.js"), 'export { default } from "./worker.js";\n');
await copyFile(manifestPath, join(output, "latest.json"));
await writeFile(join(output, "_routes.json"), JSON.stringify({
  version: 1, include: ["/releases/*"], exclude: [],
}));
await writeFile(join(output, "_headers"), `/latest.json
  Content-Type: application/json; charset=utf-8
  Cache-Control: public, max-age=60, must-revalidate, no-transform
  X-Content-Type-Options: nosniff
`);
await writeFile(join(output, "404.html"), "<!doctype html><title>404</title>Not found");
await writeFile(join(output, "index.html"), `<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ApusDesk ${tag} · 官方下载</title>
<style>
  body{font:16px/1.8 system-ui,sans-serif;max-width:42rem;margin:8vh auto;padding:0 1.25rem;background:#0b0f17;color:#e5e7eb}
  a{color:#81beff;overflow-wrap:anywhere} li{margin:.6rem 0}
</style>
<h1>ApusDesk ${tag}</h1>
<p>Windows x64 / macOS Apple Silicon · GitHub Releases 下载网关</p>
<p>点击文件名从 GitHub 直接下载。无法连接时，请选择「网关下载」。</p>
<ul>${links}</ul>
<p><a href="/latest.json">热更新签名清单</a> · <a href="${releases}/tag/${tag}">发布说明</a> · <a href="${releases}">历史版本</a></p>
</html>`);
