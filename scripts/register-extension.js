// Registers the extension on the order detail page (anchor: bo.order.action)
// Usage:  npm run register
// Needs an admin / configuration-manager token in ONESTOCK_TOKEN (or ONESTOCK_ADMIN_TOKEN).

import "dotenv/config";

const { ONESTOCK_API_URL, ONESTOCK_SITE_ID, ONESTOCK_TOKEN, ONESTOCK_ADMIN_TOKEN, EXTENSION_URL, EXTENSION_TEST_URL } = process.env;

const body = {
  site_id: ONESTOCK_SITE_ID,
  token: ONESTOCK_ADMIN_TOKEN || ONESTOCK_TOKEN,
  extension: {
    name: "Order custom info",
    description: "Shows custom order fields on the order detail page",
    url: EXTENSION_URL,
    test_url: EXTENSION_TEST_URL || EXTENSION_URL,
    injection_points: [
      {
        anchor: "bo.order.action", // button/panel on the order detail page (opens a modal)
        name: "Custom info",
        path: "/order",
        rank: 0,
        slug: "custom_info",
        // enabled_for_roles: ["customer_service"],   // optional: restrict visibility
      },
    ],
  },
};

const res = await fetch(new URL("/extensions", ONESTOCK_API_URL), {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});
const text = await res.text();
console.log(res.status, text);
if (res.ok) console.log("\n✅ Created. Save the extension id and the secret hash into .env (ONESTOCK_EXTENSION_SECRET).");
