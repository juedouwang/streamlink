/**
 * StreamLink Zero-Cost Signaling Worker (Cloudflare Workers)
 * Stores only encrypted/opaque room endpoint records in memory/KV for 180s TTL.
 * Deploy for free in 30 seconds:
 *   1. Create a Worker in Cloudflare Dashboard (or `npx wrangler deploy`)
 *   2. Optionally bind a KV namespace named `SL_ROOMS` for persistence across isolates
 *   3. Paste your Worker URL into StreamLink "诊断与详情 -> 云端信令"
 */

const MEM_ROOMS = new Map();
const ROOM_TTL_SECONDS = 180;
const ROOM_TTL_MS = ROOM_TTL_SECONDS * 1000;
const MAX_BODY_BYTES = 4096;
const DEFAULT_WG_PORT = 51820;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-SL-Sig",
  "Access-Control-Max-Age": "86400",
  "Cache-Control": "no-store",
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function constantTimeEqualHex(expectedLowerHex, providedHex) {
  if (typeof expectedLowerHex !== "string" || typeof providedHex !== "string") {
    return false;
  }
  const actualLowerHex = providedHex.toLowerCase();
  if (expectedLowerHex.length !== actualLowerHex.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < expectedLowerHex.length; i++) {
    diff |= expectedLowerHex.charCodeAt(i) ^ actualLowerHex.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyHmac(secretHashHex, sigHex, bodyText) {
  const sig = typeof sigHex === "string" ? sigHex.trim() : "";
  if (!secretHashHex || !sig || !/^[0-9a-f]{64}$/i.test(sig)) {
    return false;
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretHashHex),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(bodyText));
  const expected = [...new Uint8Array(mac)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return constantTimeEqualHex(expected, sig);
}

function parsePort(rawPort) {
  if (rawPort === undefined || rawPort === null) {
    return { ok: true, value: DEFAULT_WG_PORT };
  }
  if (
    typeof rawPort !== "number" ||
    !Number.isInteger(rawPort) ||
    rawPort < 1 ||
    rawPort > 65535
  ) {
    return { ok: false, value: DEFAULT_WG_PORT };
  }
  return { ok: true, value: rawPort };
}

function pruneExpiredRooms(now) {
  if (MEM_ROOMS.size < 256) return;
  for (const [k, item] of MEM_ROOMS) {
    if (!item || item.exp < now) {
      MEM_ROOMS.delete(k);
    }
  }
}

export default {
  async fetch(request, env) {
    try {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      const url = new URL(request.url);
      if (url.pathname === "/" || url.pathname === "/health") {
        if (request.method === "HEAD") {
          return new Response(null, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              ...CORS_HEADERS,
            },
          });
        }
        if (request.method !== "GET") {
          return jsonResponse({ ok: false, error: "Method Not Allowed" }, 405);
        }
        return jsonResponse({ ok: true, service: "streamlink-signaling", v: 1 });
      }

      const m = url.pathname.match(/^\/room\/([0-9a-f]{16,64})$/i);
      if (!m) {
        return jsonResponse({ ok: false, error: "Not Found" }, 404);
      }

      const roomId = m[1].toLowerCase();
      const key = `room:${roomId}`;

      const readRoom = async () => {
        if (env?.SL_ROOMS) {
          const v = await env.SL_ROOMS.get(key);
          if (!v) return null;
          try {
            const parsed = JSON.parse(v);
            return parsed && typeof parsed === "object" && !Array.isArray(parsed)
              ? parsed
              : null;
          } catch {
            return null;
          }
        }
        const item = MEM_ROOMS.get(key);
        if (!item || item.exp < Date.now()) {
          MEM_ROOMS.delete(key);
          return null;
        }
        return item.data;
      };

      const writeRoom = async (data) => {
        if (env?.SL_ROOMS) {
          await env.SL_ROOMS.put(key, JSON.stringify(data), {
            expirationTtl: ROOM_TTL_SECONDS,
          });
        } else {
          const now = Date.now();
          pruneExpiredRooms(now);
          MEM_ROOMS.set(key, { exp: now + ROOM_TTL_MS, data });
        }
      };

      if (request.method === "GET") {
        const data = await readRoom();
        return jsonResponse({ ok: true, room: data || {} });
      }

      if (request.method === "POST") {
        const contentType = request.headers.get("Content-Type") || "";
        const mimeType = contentType.split(";")[0].trim().toLowerCase();
        if (mimeType !== "application/json") {
          return jsonResponse(
            { ok: false, error: "Content-Type must be application/json" },
            415
          );
        }

        const raw = await request.text();
        if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) {
          return jsonResponse({ ok: false, error: "Payload Too Large" }, 413);
        }

        const sig = request.headers.get("X-SL-Sig") || "";
        if (!(await verifyHmac(roomId, sig, raw))) {
          return jsonResponse({ ok: false, error: "Forbidden" }, 403);
        }

        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON" }, 400);
        }

        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return jsonResponse({ ok: false, error: "JSON object required" }, 400);
        }

        const portRes = parsePort(body.port);
        if (!portRes.ok) {
          return jsonResponse(
            { ok: false, error: "Invalid port (expected integer 1..=65535)" },
            400
          );
        }

        const role = body.role === "host" ? "host" : "client";
        const existing = (await readRoom()) || {};
        const cur = { ...existing };
        cur[role] = {
          ipv6: typeof body.ipv6 === "string" ? body.ipv6.trim().slice(0, 64) : "",
          ipv4: typeof body.ipv4 === "string" ? body.ipv4.trim().slice(0, 32) : "",
          port: portRes.value,
          ts: Date.now(),
        };
        await writeRoom(cur);
        return jsonResponse({ ok: true, room: cur });
      }

      return jsonResponse({ ok: false, error: "Method Not Allowed" }, 405);
    } catch {
      return jsonResponse({ ok: false, error: "Internal Server Error" }, 500);
    }
  },
};
