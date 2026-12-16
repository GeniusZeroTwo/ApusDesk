import { test } from "node:test";
import assert from "node:assert/strict";
import { download } from "./worker.mjs";

const base = "https://dl.alienware.eu.org/releases/v0.8.3/";
const exe = `${base}ApusDesk.exe`;
const cdn = "https://release-assets.githubusercontent.com/github-production-release-asset/1488395124/asset?sig=example";

test("only known version-matched release assets reach GitHub", async () => {
  let calls = 0;
  for (const [url, options, status] of [
    [exe, { method: "POST" }, 405],
    [exe, { headers: { Range: "bytes=0-1,4-5" } }, 416],
    [`${base}ApusDesk-0.8.2-windows-x64.zip`, {}, 404],
    [`${base}https://example.org/file`, {}, 404],
    [exe.replace("0.8.3", "0.8.3%2F.."), {}, 404],
    [`${base}other.exe`, {}, 404],
  ]) {
    const response = await download(new Request(url, options), () => { calls++; });
    assert.equal(response.status, status);
  }
  assert.equal(calls, 0);
});

test("range and validators survive a private redirect, cookies and credentials do not", async () => {
  const request = new Request(`${exe}?url=https://example.org`, {
    headers: { Authorization: "test", Cookie: "test", Range: "bytes=1-2", "If-Range": '"abc"' },
  });
  const calls = [];
  const response = await download(request, async (url, options) => {
    calls.push({ url, options });
    if (calls.length === 1) return Response.redirect(cdn, 302);
    return new Response("ab", { status: 206, headers: {
      "Content-Range": "bytes 1-2/123", "Set-Cookie": "test", "ETag": '"abc"',
    } });
  });
  assert.deepEqual(calls.map(c => c.url), [
    "https://github.com/GeniusZeroTwo/ApusDesk/releases/download/v0.8.3/ApusDesk.exe", cdn,
  ]);
  for (const { options } of calls) {
    assert.equal(options.redirect, "manual");
    assert.equal(options.headers.get("Range"), "bytes=1-2");
    assert.equal(options.headers.get("If-Range"), '"abc"');
    assert.equal(options.headers.has("Cookie"), false);
    assert.equal(options.headers.has("Authorization"), false);
  }
  assert.equal(response.status, 206);
  assert.equal(response.headers.get("Content-Range"), "bytes 1-2/123");
  assert.equal(response.headers.has("Set-Cookie"), false);
  assert.equal(await response.text(), "ab");
});

test("reject other repositories, unexpected redirects and HTML error pages", async () => {
  for (const upstream of [
    Response.redirect(cdn.replace("1488395124", "123"), 302),
    Response.redirect(cdn.replace(".com/", ".com.example.org/"), 302),
    new Response("<html>", { headers: { "Content-Type": "text/html" } }),
  ]) {
    let calls = 0;
    const response = await download(new Request(exe), async () => { calls++; return upstream; });
    assert.equal(calls, 1);
    assert.equal(response.status, 502);
    assert.equal(response.headers.has("Location"), false);
  }
});
