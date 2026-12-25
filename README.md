<div align="center">

<a href="https://greenbasket-api-xi.vercel.app/api/health">
  <img src="./docs/hero-3d.svg" alt="GreenBasket API 3D Server Architecture Showcase" width="100%" />
</a>

<br />
<br />

[![Live Health](https://img.shields.io/badge/API%20HEALTH-200%20OK-10b981?style=for-the-badge&logo=vercel&logoColor=white)](https://greenbasket-api-xi.vercel.app/api/health)
[![AI Assistant](https://img.shields.io/badge/AI%20ENDPOINT-GEMINI%203.5%20SSE-8b5cf6?style=for-the-badge&logo=googlegemini&logoColor=white)](https://greenbasket-api-xi.vercel.app/api/ai/assistant)
[![Frontend App](https://img.shields.io/badge/FRONTEND%20CLIENT-GreenBasket-059669?style=for-the-badge&logo=react&logoColor=white)](https://green-basket-eight-omega.vercel.app)

<br />

![Node.js](https://img.shields.io/badge/Node.js-ESM%20Serverless-22c55e?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-4.21-0ea5e9?style=for-the-badge&logo=express&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-Strict%20ESM-3b82f6?style=for-the-badge&logo=typescript&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-7.10-16a34a?style=for-the-badge&logo=mongodb&logoColor=white)
![BetterAuth](https://img.shields.io/badge/BetterAuth-OAuth%20%2B%20JWT-0284c7?style=for-the-badge)
![Stripe](https://img.shields.io/badge/Stripe-Checkout-635bff?style=for-the-badge&logo=stripe&logoColor=white)

</div>

---

## About GreenBasket API

**GreenBasket API** is the TypeScript + Express serverless backend powering the [GreenBasket Smart Grocery Marketplace](https://green-basket-eight-omega.vercel.app).

It delivers role-isolated REST & proxy endpoints, BetterAuth + Google OAuth PKCE authentication with cold-start JWT recovery, hybrid MongoDB Atlas persistence with automatic local JSON fallback, server-verified cart & Direct Buy Now pricing, Stripe Checkout sessions, ImgBB media uploads, live buyer/seller notifications, and a multi-provider **SSE AI Grocery Assistant**.

---

## 3D Request & AI Pipeline

<div align="center">
  <img src="./docs/architecture-3d.svg" alt="GreenBasket Backend 3D Service Topology" width="100%" />
</div>

---

## Tech Stack & Packages Used

Everything powering `GreenBasket-API` (`package.json`):

| Category | Package | Version | Role in Backend |
| :--- | :--- | :--- | :--- |
| **HTTP Server** | `express` | `^4.21.2` | REST API, SSE streaming, CORS & static/Vite serving |
| **Database** | `mongodb` | `^7.10.1` | Cloud persistence, KPI aggregation pipelines & auto local-JSON fallback |
| **Authentication** | `better-auth` + `jsonwebtoken` | `^1.7.30` / `^9.0.3` | Google OAuth PKCE, `scrypt` passwords, HttpOnly cookies & stateless JWT recovery |
| **Payments** | `stripe` | `^23.4.0` | Server-verified Checkout sessions & payment status callbacks |
| **Uploads** | `multer` + ImgBB API | `^2.5.0` | Role-restricted multipart image validation (magic bytes) & CDN upload |
| **AI Concierge** | `@google/genai` + `fetch` SSE | `^2.4.0` | Multi-provider streaming (`Groq` → `Gemini 3.5 Flash Lite` native SSE → `Grok`) |
| **Security & Env** | `cors` + `dotenv` | `^2.8.6` / `^17.2.3` | Origin allowlist, CSRF/cookie policy & server-only secret loading |
| **Dev & Testing** | `tsx` | `^4.21.0` | TypeScript execution & `node:test` unit suites (`15/15` tests) |

---

## Module Architecture

| File | Responsibility |
| :--- | :--- |
| [`api/index.ts`](./api/index.ts) | Vercel serverless entry handler exporting the Express app |
| [`server.ts`](./server.ts) | Security headers, rate limiters, CORS, auth/product/order/dashboard/AI routes & GET `/api/ai/assistant` diagnostics |
| [`auth.ts`](./auth.ts) | BetterAuth integration, Google OAuth PKCE (`login` vs `register` intent), `scrypt` hashing, cold-start JWT recovery & RBAC middleware |
| [`proxy.ts`](./proxy.ts) | Unified router for `/api/stores*`, `/api/cart*`, `/api/notifications*` & `/api/proxy/*` |
| [`services.ts`](./services.ts) | Multi-provider AI SSE streaming (`Groq` → `Gemini 3.5` native SSE → `Grok`), 30s starter cache, Stripe sessions, ImgBB uploads & analytics KPIs |
| [`db.ts`](./db.ts) | Schemas, 4 seeded partner stores + managers, 24 organic products, coupons, reviews, notifications & MongoDB sync |
| [`pricing.ts`](./pricing.ts) | Server-authoritative discount pricing, coupon validation & password strength checks |
| [`analytics.test.ts`](./analytics.test.ts) & [`pricing.test.ts`](./pricing.test.ts) | Automated test suite verifying KPIs, Mongo error parsing, AI provider ordering, OAuth state, JWT claims & pricing math |

---

## AI Assistant Engine

- **Priority Chain**: `GROQ_API_KEY` → `GEMINI_API_KEY` (`gemini-3.5-flash-lite` via native `:streamGenerateContent?alt=sse` with `thought` part filtering, falling back to `gemini-2.5-flash`) → `GROK_API_KEY` / `XAI_API_KEY`.
- **Hedged & Cached**: 30-second query cache for instant starter answers + real-time Server-Sent Events (`POST /api/ai/assistant/stream`) + browser-friendly status endpoint (`GET /api/ai/assistant`).

---

<details>
<summary><b>API Endpoint Reference (Click to expand)</b></summary>

| Group | Endpoints |
| :--- | :--- |
| **Health & Config** | `GET /api/health` (DB & AI provider status), `GET /api/auth/providers`, `GET /api/payments/config` |
| **Auth & Profile** | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/bootstrap`, `PATCH /api/profile`, `GET /api/auth/google/start`, `GET /auth/callback`, `ALL /api/better-auth/*` |
| **Catalog & Stores** | `GET /api/storefront/summary`, `GET /api/stores`, `GET /api/stores/:id`, `GET /api/products`, `GET /api/products/featured`, `GET /api/products/deals`, `GET /api/products/suggestions`, `GET /api/products/:id`, `POST /api/products/:id/reviews`, `GET /api/coupons/active` |
| **Cart, Wishlist & Alerts** | `GET/PUT /api/cart`, `GET /api/wishlist`, `POST /api/wishlist/toggle`, `POST /api/coupons/validate`, `/api/notifications*`, `/api/proxy/*` |
| **Orders & Payments** | `POST /api/orders` (`source: 'cart' \| 'buynow'`), `GET /api/payments/stripe/success`, `/api/payments/fail`, `/api/payments/cancel`, `POST /api/payments/callback` |
| **Customer Portal** | `GET /api/customer/dashboard`, `PATCH /api/customer/orders/:id/cancel` |
| **Store Manager (Isolated)** | `GET /api/manager/dashboard`, `POST /api/manager/products`, `PATCH /api/manager/products/:id`, `DELETE /api/manager/products/:id`, `PATCH /api/manager/orders/:id/status`, `POST /api/upload` |
| **Admin Portal** | `GET /api/admin/dashboard`, `PATCH /api/admin/managers/:id/toggle`, `POST /api/admin/coupons` |
| **AI Assistant** | `GET/POST /api/ai/assistant`, `GET/POST /api/ai/assistant/stream` |

</details>

<details>
<summary><b>Environment Variables (`backend/.env.example`)</b></summary>

- **Server**: `PORT` (default `3000`)
- **AI Providers**: `GROQ_API_KEY`, `GEMINI_API_KEY`, `GROK_API_KEY`, `XAI_API_KEY`, optional `GROQ_MODEL` / `GEMINI_MODEL` / `GROK_MODEL`
- **Database**: `MONGODB_URI`, `MONGODB_DB_NAME`
- **Auth & OAuth**: `JWT_SECRET`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `ADMIN_PASSCODE`
- **Payments & Media**: `STRIPE_SECRET_KEY`, `IMGBB_API_KEY`
- **URLs & CORS**: `APP_URL`, `FRONTEND_URL`, `CLIENT_URL`, `SERVER_URL`, `ALLOWED_ORIGINS`

</details>

---

## Security & Vercel Deployment Rules

- **Strict Role Isolation**: Store Manager routes scope every read/write to `req.user.storeId`.
- **Zero Leaked Secrets**: All API keys remain strictly server-side in environment variables.
- **ESM Compatibility**: Relative TypeScript imports inside `backend/` use `.js` extensions (e.g. `./services.js`) so Vercel's Node ESM runtime loads compiled modules cleanly.

## Scripts

```bash
npm install
npm run dev      # Start local dev server (tsx ./index.ts)
npm run start    # Start production server (node --experimental-strip-types ./index.ts)
npm test         # Run analytics.test.ts + pricing.test.ts
```

---

<div align="center">

**Built for GreenBasket** • Live API: [`greenbasket-api-xi.vercel.app`](https://greenbasket-api-xi.vercel.app/api/health) • Frontend App: [`GreenBasket`](https://github.com/Kowshikkantidasbd/GreenBasket)

</div>
