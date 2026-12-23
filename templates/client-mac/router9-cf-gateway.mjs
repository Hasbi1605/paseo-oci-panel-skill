#!/usr/bin/env node
/**
 * Local loopback HTTPS AI Gateway proxy (127.0.0.1:20130 -> https://router.example.com).
 *
 * Injects Cloudflare Access Service Token headers automatically so tools that do not
 * forward custom HTTP headers (such as Paseo's codex-9router dynamic provider) can
 * stream Responses/Chat/Images traffic over Cloudflare Tunnel (QUIC) without SSH drops.
 */
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";

const LISTEN_HOST = "127.0.0.1";
const LISTEN_PORT = Number(process.env.ROUTER9_GW_PORT || 20130);
const SECRET_FILE =
  process.env.ROUTER9_CF_SECRET_FILE ||
  path.join(os.homedir(), ".codex", "secrets", "cf-access-9router.env");

function loadConfig() {
  const txt = fs.readFileSync(SECRET_FILE, "utf8");
  const kv = {};
  for (const raw of txt.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq > 0) kv[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  const clientId = kv.CF_ACCESS_9ROUTER_CLIENT_ID;
  const clientSecret = kv.CF_ACCESS_9ROUTER_CLIENT_SECRET;
  const upstreamHost =
    process.env.ROUTER9_UPSTREAM_HOST || kv.ROUTER9_UPSTREAM_HOST;
  if (!clientId || !clientSecret || !upstreamHost) {
    throw new Error(
      "Missing CF_ACCESS_9ROUTER_CLIENT_ID, CF_ACCESS_9ROUTER_CLIENT_SECRET, or ROUTER9_UPSTREAM_HOST in " +
        SECRET_FILE
    );
  }
  return { clientId, clientSecret, upstreamHost };
}

const { clientId, clientSecret, upstreamHost } = loadConfig();
const agent = new https.Agent({
  keepAlive: true,
  keepAliveMsecs: 15000,
  maxSockets: 32,
});

const server = http.createServer((req, res) => {
  if (req.socket) req.socket.setNoDelay(true);
  if (res.socket) res.socket.setNoDelay(true);

  if (req.url === "/_gw/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, upstream: `https://${upstreamHost}` }));
    return;
  }

  const headers = { ...req.headers };
  delete headers.host;
  delete headers.connection;
  headers.host = upstreamHost;
  headers["cf-access-client-id"] = clientId;
  headers["cf-access-client-secret"] = clientSecret;
  if (
    !headers["user-agent"] ||
    String(headers["user-agent"]).startsWith("Python-urllib")
  ) {
    headers["user-agent"] = "router9-cf-gateway/1.0";
  }

  const upstreamReq = https.request(
    {
      hostname: upstreamHost,
      port: 443,
      path: req.url || "/",
      method: req.method,
      headers,
      agent,
    },
    (upstreamRes) => {
      const t0 = Date.now();
      const outHeaders = { ...upstreamRes.headers };
      delete outHeaders.connection;
      delete outHeaders["keep-alive"];
      res.writeHead(upstreamRes.statusCode || 502, outHeaders);
      res.flushHeaders();
      upstreamRes.on("end", () => {
        console.log(
          `[${new Date().toISOString()}] ${req.method} ${req.url} -> ${upstreamRes.statusCode} (${Date.now() - t0}ms)`
        );
      });
      upstreamRes.pipe(res);
    }
  );

  upstreamReq.setTimeout(0);
  upstreamReq.on("error", (err) => {
    console.error(
      `[${new Date().toISOString()}] upstream error:`,
      err.code || err.message
    );
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "gateway_upstream_error",
          detail: err.code || err.message,
        })
      );
    } else {
      res.destroy(err);
    }
  });

  req.on("aborted", () => upstreamReq.destroy());
  res.on("close", () => {
    if (!res.writableEnded) upstreamReq.destroy();
  });

  req.pipe(upstreamReq);
});

server.requestTimeout = 0;
server.headersTimeout = 0;
server.keepAliveTimeout = 65000;

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  console.log(
    `[${new Date().toISOString()}] router9-cf-gateway listening on http://${LISTEN_HOST}:${LISTEN_PORT} -> https://${upstreamHost}`
  );
});
