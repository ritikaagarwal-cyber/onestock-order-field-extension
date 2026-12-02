// OneStock UI extension backend
// - serves the iframe frontend (public/index.html)
// - verifies the extension_signature sent by OneStock
// - proxies the Order API with an application user (credentials never reach the browser)

import "dotenv/config";
import express from "express";
import crypto from "crypto";
import https from "https";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

const {
  PORT = 3000,
  ONESTOCK_API_URL,
  ONESTOCK_SITE_ID,
  ONESTOCK_TOKEN,
  ONESTOCK_EXTENSION_SECRET,
  ORDER_FIELDS = "",
  DEV_SKIP_SIGNATURE = "false",
  SESSION_SECRET = crypto.randomBytes(32).toString("hex"),
} = process.env;

const SESSION_TTL_MS = 30 * 60 * 1000; // 30 min

// "Label=path.a.b,Other=path.c" -> [{label, path}]
const FIELDS = ORDER_FIELDS.split(",")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => {
    const [label, p] = s.split("=").map((x) => x.trim());
    return { label, path: p || label };
  });

// Allow OneStock to embed us in an iframe
app.use((req, res, next) => {
  res.setHeader("Content-Security-Policy", "frame-ancestors https://*.onestock-retail.com 'self'");
  next();
});
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// ---------- Security helpers ----------

// Verify the signature OneStock sends in onestock_data.
// Format: "t=<unix seconds>,h0=<hex>[,h1=<hex>,h2=<hex>]" (h1/h2 = previous keys during rotation).
// Each h = hex HMAC-SHA256 of `${t}.${extension_id}##${user_id}`, keyed with the extension's hash_key.
// Signatures older than 6 hours are rejected (OneStock's recommendation).
const SIGNATURE_MAX_AGE_S = 6 * 3600;
function verifyExtensionSignature({ extensionId, userId, signature }) {
  if (DEV_SKIP_SIGNATURE === "true") return true;
  if (!extensionId || !userId || !signature || !ONESTOCK_EXTENSION_SECRET) return false;

  const parts = new Map();
  for (const part of String(signature).split(",")) {
    const i = part.indexOf("=");
    if (i > 0) parts.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
  }
  const t = Number(parts.get("t"));
  if (!Number.isFinite(t) || t <= 0) return false;
  if (Math.abs(Date.now() / 1000 - t) > SIGNATURE_MAX_AGE_S) return false;
  const hashes = [...parts].filter(([k]) => /^h\d+$/.test(k)).map(([, v]) => v);

  const message = `${t}.${extensionId}##${userId}`;
  // hash_key is used as-is (OneStock's reference); its base64-decoded bytes are also accepted.
  const keys = [ONESTOCK_EXTENSION_SECRET, Buffer.from(ONESTOCK_EXTENSION_SECRET, "base64")];
  for (const key of keys) {
    const expected = Buffer.from(crypto.createHmac("sha256", key).update(message).digest("hex"));
    for (const h of hashes) {
      const got = Buffer.from(h);
      if (got.length === expected.length && crypto.timingSafeEqual(got, expected)) return true;
    }
  }
  return false;
}

// Minimal signed session token (no extra dependency): base64(payload).hmac
function issueSession(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + SESSION_TTL_MS })).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}
function readSession(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (sig !== expected) return null;
  const data = JSON.parse(Buffer.from(body, "base64url").toString());
  return data.exp > Date.now() ? data : null;
}

// ---------- OneStock API ----------

// OneStock APIs authenticate with site_id + token in the JSON body, and some GET
// endpoints take a body (see "GET requests with bodies" in the developer portal).
// fetch() can't send a GET body, so we use the raw http(s) module.
function onestockRequest(method, apiPath, body) {
  const url = new URL(apiPath, ONESTOCK_API_URL);
  const payload = JSON.stringify(body || {});
  const lib = url.protocol === "http:" ? http : https;
  return new Promise((resolve, reject) => {
    const req = lib.request(
      url,
      { method, headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          if (res.statusCode >= 400) return reject(new Error(`OneStock ${res.statusCode}: ${data}`));
          try { resolve(JSON.parse(data)); } catch { resolve(data); }
        });
      }
    );
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

// GET /v3/orders/{id} with site_id + token (+ fields) in the JSON body; response is { order: {...} }.
async function getOrder(orderId) {
  const res = await onestockRequest("GET", `/v3/orders/${encodeURIComponent(orderId)}`, {
    site_id: ONESTOCK_SITE_ID,
    token: ONESTOCK_TOKEN,
    fields: ["id", "information"],
  });
  return res.order || res;
}

// Resolve "a.b.c" against an object, also matching keys that themselves contain dots
// (e.g. Shopify metafields: information.shopify_metafields["custom.fraud_status"]).
// At each level the longest matching key wins.
function getPath(obj, p) {
  const parts = p.split(".");
  let cur = obj;
  let i = 0;
  while (i < parts.length) {
    if (cur == null || typeof cur !== "object") return undefined;
    let matched = false;
    for (let j = parts.length; j > i; j--) {
      const key = parts.slice(i, j).join(".");
      if (Object.prototype.hasOwnProperty.call(cur, key)) {
        cur = cur[key];
        i = j;
        matched = true;
        break;
      }
    }
    if (!matched) return undefined;
  }
  return cur;
}

// ---------- Routes ----------

// 1) Frontend sends what it received from OneStock -> we verify -> issue session
app.post("/api/session", (req, res) => {
  const { extensionId, userId, signature, orderId } = req.body || {};
  if (!verifyExtensionSignature({ extensionId, userId, signature })) {
    return res.status(401).json({ error: "Invalid extension signature" });
  }
  res.json({ session: issueSession({ userId, orderId }) });
});

// 2) Return the configured custom fields for the order
app.get("/api/order-fields", async (req, res) => {
  const session = readSession(req.get("x-session"));
  if (!session) return res.status(401).json({ error: "Session expired" });

  const orderId = req.query.order_id;
  if (!orderId || orderId !== session.orderId) return res.status(403).json({ error: "Order mismatch" });

  try {
    const order = await getOrder(orderId);
    res.json({
      orderId,
      fields: FIELDS.map((f) => ({ label: f.label, value: getPath(order, f.path) ?? null })),
    });
  } catch (err) {
    console.error(err);
    res.status(502).json({ error: "Could not load order from OneStock" });
  }
});

app.get("/health", (_, res) => res.send("ok"));

app.listen(PORT, () => console.log(`Extension running on http://localhost:${PORT}  (fields: ${FIELDS.map((f) => f.label).join(", ")})`));
