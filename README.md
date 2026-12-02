# OneStock UI extension – show custom order fields on the order page

Adds a **"Custom info"** entry to the OneStock back-office order detail page
(anchor `bo.order.action`). Clicking it opens a panel showing your custom order field(s).

```
Order page (OneStock BO)
 └─ iframe → public/index.html
       ├─ postMessage handshake → receives order_id + extension_signature
       ├─ POST /api/session      → backend verifies signature, issues 30-min session
       └─ GET  /api/order-fields → backend calls OneStock Order API with app user → returns field values
```

## 1. Configure
```bash
npm install
cp .env.example .env     # then fill it in
```
Key setting – which fields to show (path is inside the order JSON):
```
ORDER_FIELDS=Fraud score=information.fraud_score,Campaign=information.campaign
```
Tip: fetch one order through the API first and copy the exact path of your field.

## 2. Test locally
```bash
DEV_SKIP_SIGNATURE=true npm start
# open http://localhost:3000/?mock_order_id=<a real order id in your sandbox>
```
You should see the field table. If the value is "—", the path in `ORDER_FIELDS` is wrong
or the order doesn't carry the field.

## 3. Deploy
Host on any HTTPS host (Render, Railway, Azure App Service, AWS, Vercel with a Node server…).
OneStock does not host extensions. Set the same env vars there, with `DEV_SKIP_SIGNATURE=false`.

## 4. Register in OneStock
Set `EXTENSION_URL` / `EXTENSION_TEST_URL` and an admin/config-manager token, then:
```bash
npm run register
```
(or send the same `POST /extensions` payload from Postman, or give the details to your OneStock contact).
Put the returned **secret hash** in `ONESTOCK_EXTENSION_SECRET` and restart.

## 5. Use it
Open any order in the back office → burger/actions menu → **Custom info**.

## ⚠ Check against your developer portal (some OneStock docs need login)
1. **Get-order endpoint & response shape** – `getOrder()` in `server.js`.
2. **Signature format** – `verifyExtensionSignature()`; compare with the Node.js example on
   *UI Extensibility – How to develop UI Extensions* (hex/base64, 6-hour timestamp rule).
3. **`onestock_data` payload shape** – `public/index.html` handles both `msg.order_id` and `msg.data.order_id`.

## Optional
- Restrict to roles: add `enabled_for_roles` in `scripts/register-extension.js`.
- Native look: rebuild `index.html` in Vue with the OneStock design system.
- Translations: use the `lang` URL param; BO labels use keys `extensions.{extension_name}.{slug}`.
