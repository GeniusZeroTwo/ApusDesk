// Cloudflare Pages advanced mode. Only /releases/* invokes this Worker.
// No GitHub token is needed to serve public ApusDesk release assets.
export const releases = "https://github.com/GeniusZeroTwo/ApusDesk/releases";
const assetPrefix = "https://release-assets.githubusercontent.com/github-production-release-asset/1488395124/";
const versionPattern = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function filesFor(version) {
  if (typeof version !== "string" || version.length > 80 || !versionPattern.test(version)) {
    return [];
  }
  return [
    "ApusDesk.exe",
    `ApusDesk-${version}-windows-x64.zip`,
    `ApusDesk-${version}-macos-arm64.dmg`,
    `ApusDesk-${version}-macos-arm64.app.tar.gz`,
    "latest.json",
  ];
}

function failure(status, headers = {}) {
  return new Response(null, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export async function download(request, fetchUpstream = fetch) {
  const { method } = request;
  if (method !== "GET" && method !== "HEAD") return failure(405, { Allow: "GET, HEAD" });
  const match = /^\/releases\/v([^/]+)\/([^/]+)$/.exec(new URL(request.url).pathname);
  if (!match || !filesFor(match[1]).includes(match[2])) return failure(404);
  const [, version, file] = match;

  // Forward only single byte ranges and validators. Never pass through client
  // cookies, Authorization, query strings, or arbitrary destination headers.
  const headers = new Headers({ "Accept-Encoding": "identity", "User-Agent": "ApusDesk-Downloads" });
  const range = request.headers.get("Range");
  if (range && !/^bytes=(?:\d{1,19}-\d{0,19}|-\d{1,19})$/i.test(range)) return failure(416);
  for (const key of ["Range", "If-Range", "If-None-Match", "If-Modified-Since"]) {
    if (request.headers.has(key)) headers.set(key, request.headers.get(key));
  }

  const options = { method, headers, redirect: "manual", signal: request.signal };
  try {
    // Resolve GitHub's expiring signed URL for this request only. Keep the
    // redirect server-side so the client never needs to reach GitHub directly.
    let response = await fetchUpstream(`${releases}/download/v${version}/${file}`, options);
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("Location");
      await response.body?.cancel();
      if (!location || !new URL(location).href.startsWith(assetPrefix)) return failure(502);
      response = await fetchUpstream(location, options);
    }
    if (![200, 206, 304, 416].includes(response.status)
        || (response.status === 206 && !response.headers.has("Content-Range"))
        || (response.ok && /text\/html/i.test(response.headers.get("Content-Type") || ""))) {
      await response.body?.cancel();
      return failure(response.status === 404 ? 404 : 502);
    }

    const out = new Headers({
      "Cache-Control": response.ok ? "private, max-age=300, no-transform" : "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Type": file === "latest.json" ? "application/json" : "application/octet-stream",
    });
    if (file !== "latest.json") out.set("Content-Disposition", `attachment; filename="${file}"`);
    for (const key of ["Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified"]) {
      if (response.status === 416 && key === "Content-Length") continue;
      if (response.headers.has(key)) out.set(key, response.headers.get(key));
    }
    if (response.status === 416) await response.body?.cancel();
    // Hand the native stream directly to workerd; never buffer the installer.
    return new Response(method === "HEAD" || response.status === 416 ? null : response.body, {
      status: response.status, headers: out,
    });
  } catch {
    return failure(502);
  }
}

export default {
  fetch(request) {
    return download(request);
  },
};
