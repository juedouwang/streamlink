#!/usr/bin/env node
/**
 * Local HTTP bridge for `signaling-worker/worker.js` (Node 22, zero external deps).
 *
 * Usage:
 *   node tests/e2e_signaling_server.mjs --port 18787
 *   node tests/e2e_signaling_server.mjs --self-test
 *
 * Faithfully bridges Node `node:http` IncomingMessage/ServerResponse <-> Fetch API
 * Request/Response so compiled `StreamLink.exe --test-signaling http://127.0.0.1:<port>`
 * exercises the real Rust reqwest + HMAC-SHA256 <-> worker.js Web Crypto roundtrip.
 */

import http from "node:http";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../signaling-worker/worker.js";

const MAX_READ_BYTES = 64 * 1024;

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_READ_BYTES) {
        req.destroy(new Error("Request body exceeded bridge safety limit"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function nodeHeadersToWebHeaders(rawHeaders) {
  const headers = new Headers();
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}

export function createSignalingServer(env = {}) {
  return http.createServer(async (req, res) => {
    try {
      const host = req.headers.host || "127.0.0.1";
      const url = new URL(req.url || "/", `http://${host}`);
      const method = (req.method || "GET").toUpperCase();
      const headers = nodeHeadersToWebHeaders(req.headers);

      const init = { method, headers };
      if (method !== "GET" && method !== "HEAD") {
        const bodyBuf = await readRequestBody(req);
        if (bodyBuf.length > 0) {
          init.body = bodyBuf;
        }
      }

      const webRequest = new Request(url.toString(), init);
      const webResponse = await worker.fetch(webRequest, env);

      res.statusCode = webResponse.status;
      webResponse.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });

      if (method === "HEAD") {
        res.end();
        return;
      }
      const respBuf = Buffer.from(await webResponse.arrayBuffer());
      res.end(respBuf);
    } catch (err) {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("content-type", "text/plain; charset=utf-8");
      }
      res.end(`Bridge error: ${err instanceof Error ? err.message : String(err)}`);
    }
  });
}

export async function startServer({ host = "127.0.0.1", port = 18787 } = {}) {
  const server = createSignalingServer({});
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const baseUrl = `http://${host}:${actualPort}`;
  return { server, host, port: actualPort, baseUrl };
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function hmacSha256Hex(key, body) {
  return crypto.createHmac("sha256", key).update(body, "utf8").digest("hex");
}

async function runSelfTest() {
  const { server, baseUrl } = await startServer({ host: "127.0.0.1", port: 0 });
  try {
    // 1. Health endpoints & CORS preflight
    const healthResp = await fetch(`${baseUrl}/`);
    assert.equal(healthResp.status, 200, "GET / must return 200");
    assert.equal(healthResp.headers.get("access-control-allow-origin"), "*");
    const healthJson = await healthResp.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.service, "streamlink-signaling");

    const health2Resp = await fetch(`${baseUrl}/health`);
    assert.equal(health2Resp.status, 200, "GET /health must return 200");

    const optResp = await fetch(`${baseUrl}/room/${"a".repeat(64)}`, { method: "OPTIONS" });
    assert.equal(optResp.status, 204, "OPTIONS must return 204");
    assert.equal(optResp.headers.get("access-control-allow-origin"), "*");

    const notFoundResp = await fetch(`${baseUrl}/unknown/path`);
    assert.equal(notFoundResp.status, 404, "Unknown path must return 404");

    // Derive roomId identically to signaling.rs::room_id_from_token
    const syncToken = "sl-bridge-selftest-token-2026";
    const roomId = sha256Hex(`sl-room:${syncToken}`);
    const roomUrl = `${baseUrl}/room/${roomId}`;

    // 2. Empty room GET
    const emptyResp = await fetch(roomUrl);
    assert.equal(emptyResp.status, 200, "GET empty room must return 200");
    const emptyJson = await emptyResp.json();
    assert.equal(emptyJson.ok, true);
    assert.deepEqual(emptyJson.room, {});

    // 3. Invalid Content-Type -> 415; invalid HMAC -> 403
    const hostBody = JSON.stringify({
      role: "host",
      ipv6: "2400:3200::1",
      ipv4: "198.51.100.10",
      port: 51820,
    });
    const wrongCtResp = await fetch(roomUrl, {
      method: "POST",
      headers: {
        "Content-Type": "text/plain",
        "X-SL-Sig": hmacSha256Hex(roomId, hostBody),
      },
      body: hostBody,
    });
    assert.equal(wrongCtResp.status, 415, "Non-JSON Content-Type must return 415");

    const badSigResp = await fetch(roomUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SL-Sig": "0".repeat(64),
      },
      body: hostBody,
    });
    assert.equal(badSigResp.status, 403, "Invalid HMAC must return 403");

    // 4. Valid Host publish
    const hostSig = hmacSha256Hex(roomId, hostBody);
    const hostResp = await fetch(roomUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SL-Sig": hostSig,
      },
      body: hostBody,
    });
    assert.equal(hostResp.status, 200, "Host POST must return 200");
    const hostJson = await hostResp.json();
    assert.equal(hostJson.ok, true);
    assert.equal(hostJson.room.host.ipv6, "2400:3200::1");
    assert.equal(hostJson.room.host.ipv4, "198.51.100.10");
    assert.equal(hostJson.room.host.port, 51820);

    // 5. Valid Client publish with omitted port (defaults to 51820) -> BOTH host & client visible
    const clientBody = JSON.stringify({
      role: "client",
      ipv6: "2400:3200::2",
      ipv4: "198.51.100.20",
    });
    const clientSig = hmacSha256Hex(roomId, clientBody);
    const clientResp = await fetch(roomUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SL-Sig": clientSig,
      },
      body: clientBody,
    });
    assert.equal(clientResp.status, 200, "Client POST must return 200");
    const clientJson = await clientResp.json();
    assert.equal(clientJson.ok, true);
    assert.equal(clientJson.room.host.ipv6, "2400:3200::1");
    assert.equal(clientJson.room.client.ipv6, "2400:3200::2");
    assert.equal(clientJson.room.client.port, 51820);

    // 6. GET room confirms persistence of both peers
    const getResp = await fetch(roomUrl);
    assert.equal(getResp.status, 200);
    const getJson = await getResp.json();
    assert.equal(getJson.ok, true);
    assert.equal(getJson.room.host.ipv4, "198.51.100.10");
    assert.equal(getJson.room.client.ipv4, "198.51.100.20");

    // 7. Invalid JSON / non-object JSON / invalid port with valid HMAC -> 400
    for (const badPayload of [
      "{not-valid-json",
      "[1,2,3]",
      JSON.stringify({ role: "host", port: 70000 }),
      JSON.stringify({ role: "host", port: 0 }),
    ]) {
      const badResp = await fetch(roomUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-SL-Sig": hmacSha256Hex(roomId, badPayload),
        },
        body: badPayload,
      });
      assert.equal(badResp.status, 400, `Payload ${badPayload} must return 400`);
    }

    // 8. Oversized payload (> 4096 bytes) -> 413
    const hugeBody = "x".repeat(4100);
    const hugeResp = await fetch(roomUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SL-Sig": hmacSha256Hex(roomId, hugeBody),
      },
      body: hugeBody,
    });
    assert.equal(hugeResp.status, 413, "Oversized body must return 413");

    // 9. Unsupported method -> 405
    const delResp = await fetch(roomUrl, { method: "DELETE" });
    assert.equal(delResp.status, 405, "DELETE must return 405");

    console.log(`E2E SIGNALING SERVER SELF-TEST OK! (${baseUrl})`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function parseArgs(argv) {
  const opts = {
    selfTest: false,
    host: "127.0.0.1",
    port: Number(process.env.PORT || 18787),
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--self-test") {
      opts.selfTest = true;
    } else if (arg === "--port" && i + 1 < argv.length) {
      opts.port = Number(argv[++i]);
    } else if (arg === "--host" && i + 1 < argv.length) {
      opts.host = argv[++i];
    }
  }
  if (!Number.isInteger(opts.port) || opts.port < 0 || opts.port > 65535) {
    throw new Error(`Invalid port: ${opts.port}`);
  }
  return opts;
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.selfTest) {
    runSelfTest().catch((err) => {
      console.error("E2E SIGNALING SERVER SELF-TEST FAILED:", err);
      process.exit(1);
    });
  } else {
    startServer({ host: opts.host, port: opts.port })
      .then(({ server, baseUrl }) => {
        console.log(`SIGNALING_SERVER_READY ${baseUrl}`);
        const shutdown = () => {
          server.close(() => process.exit(0));
          setTimeout(() => process.exit(0), 2000).unref();
        };
        process.on("SIGINT", shutdown);
        process.on("SIGTERM", shutdown);
      })
      .catch((err) => {
        console.error("Failed to start signaling server:", err);
        process.exit(1);
      });
  }
}
