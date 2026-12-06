const rawOrigin = "https://raw.githubusercontent.com";
const encoder = new TextEncoder();

async function validToken(provided, expected) {
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
}

function privateHeaders(source) {
  const headers = new Headers(source);
  headers.set("Cache-Control", "private, no-store");
  headers.set("CDN-Cache-Control", "no-store");
  headers.set("Cloudflare-CDN-Cache-Control", "no-store");
  return headers;
}

function reply(message, status, headers) {
  return new Response(message, { status, headers: privateHeaders(headers) });
}

function rawFile(pathname, owner, repo, branch) {
  const upstream = new URL(rawOrigin);
  if (!pathname.startsWith("/https://")) {
    const repository = [owner, repo, branch].map(encodeURIComponent).join("/");
    upstream.pathname = `/${repository}${pathname}`;
    return upstream;
  }

  let supplied;
  try {
    supplied = new URL(pathname.slice(1));
  } catch {
    return null;
  }
  if (supplied.origin !== rawOrigin || supplied.username || supplied.password) {
    return null;
  }
  const [, rawOwner, rawRepo] = supplied.pathname.split("/");
  if (rawOwner?.toLowerCase() !== owner.toLowerCase() ||
      rawRepo?.toLowerCase() !== repo.toLowerCase()) {
    return null;
  }
  upstream.pathname = supplied.pathname;
  return upstream;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!env.TOKEN) {
      return reply("Download authentication is unavailable.", 503);
    }

    // Revalidate every request. Never reuse a previous request's credentials.
    const tokens = url.searchParams.getAll("token");
    if (tokens.length !== 1 || !tokens[0] || !(await validToken(tokens[0], env.TOKEN))) {
      return reply("Authentication required.", 401);
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return reply("Method not allowed.", 405, { Allow: "GET, HEAD" });
    }
    if (url.pathname === "/") {
      return reply(request.method === "HEAD" ? null : "Authenticated GitHub file relay.", 200);
    }
    if (!env.GH_TOKEN || !env.GH_NAME || !env.GH_REPO || !env.GH_BRANCH) {
      return reply("The repository is not configured.", 503);
    }

    const upstream = rawFile(url.pathname, env.GH_NAME, env.GH_REPO, env.GH_BRANCH);
    if (!upstream) {
      return reply("This file is outside the configured repository.", 404);
    }

    let response;
    try {
      response = await fetch(upstream.href, {
        method: request.method,
        headers: { Authorization: `token ${env.GH_TOKEN}` },
        redirect: "manual",
        cf: { cacheTtl: 0 },
      });
    } catch {
      return reply("The repository is unavailable.", 502);
    }

    if (response.status >= 300 && response.status < 400) {
      return reply("The repository returned an unexpected redirect.", 502);
    }

    return new Response(request.method === "HEAD" ? null : response.body, {
      status: response.status,
      headers: privateHeaders(response.headers),
    });
  },
};
