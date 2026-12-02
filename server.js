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
// Documented scheme: HMAC-SHA256 over `${extension_id}##${user_id}` with the secret hash.
// ⚠ Compare with the Node.js example on OneStock's "How to develop UI Extensions" page
//   (encoding + the 6-hour timestamp rule) and adjust this function if it differs.
function verifyExtensionSignature({ extensionId, userId, signature }) {
  if (DEV_SKIP_SIGNATURE === "true") return true;
  if (!extensionId || !userId || !signature || !ONESTOCK_EXTENSION_SECRET) return false;
  const expected = crypto
    .createHmac("sha256", ONESTOCK_EXTENSION_SECRET)
    .update(`${extensionId}##${userId}`)
    .digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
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

// ⚠ Verify the exact "get order" endpoint & response shape in your developer portal.
async function getOrder(orderId) {
  const res = await onestockRequest("GET", `/orders/${encodeURIComponent(orderId)}`, {
    site_id: ONESTOCK_SITE_ID,
    token: ONESTOCK_TOKEN,
  });
  return res.order || res; // response is usually wrapped as { order: {...} }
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
