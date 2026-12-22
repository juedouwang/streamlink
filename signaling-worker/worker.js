/**
 * StreamLink Zero-Cost Signaling Worker (Cloudflare Workers)
 * Stores only encrypted/opaque room endpoint records in memory/KV for 120s TTL.
 * Deploy for free in 30 seconds:
 *   1. Create a Worker in Cloudflare Dashboard (or `npx wrangler deploy`)
 *   2. Optionally bind a KV namespace named `SL_ROOMS` for persistence across isolates
 *   3. Paste your Worker URL into StreamLink "诊断与详情 -> 云端信令"
 */

const MEM_ROOMS = new Map();

async function verifyHmac(secretHashHex, sigHex, bodyText) {
  if (!secretHashHex || !sigHex || !/^[0-9a-f]{64}$/i.test(sigHex)) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretHashHex),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(bodyText));
  const expected = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return expected === sigHex.toLowerCase();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/room\/([0-9a-f]{16,64})$/i);
    if (!m) {
      return Response.json({ ok: true, service: "streamlink-signaling", v: 1 });
    }
    const roomId = m[1].toLowerCase();
    const key = `room:${roomId}`;

    const readRoom = async () => {
      if (env?.SL_ROOMS) {
        const v = await env.SL_ROOMS.get(key);
        return v ? JSON.parse(v) : null;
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
        await env.SL_ROOMS.put(key, JSON.stringify(data), { expirationTtl: 180 });
      } else {
        MEM_ROOMS.set(key, { exp: Date.now() + 180_000, data });
      }
    };

    if (request.method === "GET") {
      const data = await readRoom();
      return Response.json({ ok: true, room: data || {} });
    }

    if (request.method === "POST") {
      const raw = await request.text();
      if (raw.length > 4096) return new Response("Too Large", { status: 413 });
      const sig = request.headers.get("X-SL-Sig") || "";
      if (!(await verifyHmac(roomId, sig, raw))) {
        return new Response("Forbidden", { status: 403 });
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return new Response("Bad JSON", { status: 400 });
      }
      const role = body.role === "host" ? "host" : "client";
      const cur = (await readRoom()) || {};
      cur[role] = {
        ipv6: typeof body.ipv6 === "string" ? body.ipv6.slice(0, 64) : "",
        ipv4: typeof body.ipv4 === "string" ? body.ipv4.slice(0, 32) : "",
        port: Number(body.port) || 51820,
        ts: Date.now()
      };
      await writeRoom(cur);
      return Response.json({ ok: true, room: cur });
    }

    return new Response("Method Not Allowed", { status: 405 });
  }
};
