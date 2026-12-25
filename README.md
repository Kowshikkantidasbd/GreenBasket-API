<div align="center">

<a href="https://greenbasket-api-xi.vercel.app/api/health">
  <img src="./docs/hero-3d.svg" alt="GreenBasket API 3D Isometric Server Showcase" width="100%" />
</a>

<br />

[![Live Health](https://img.shields.io/badge/API%20HEALTH-200%20OK-10b981?style=for-the-badge&logo=vercel&logoColor=white)](https://greenbasket-api-xi.vercel.app/api/health)
[![AI Assistant](https://img.shields.io/badge/AI%20STATUS-GEMINI%203.5%20SSE-8b5cf6?style=for-the-badge&logo=googlegemini&logoColor=white)](https://greenbasket-api-xi.vercel.app/api/ai/assistant)
[![Frontend App](https://img.shields.io/badge/FRONTEND%20CLIENT-GreenBasket-059669?style=for-the-badge&logo=react&logoColor=white)](https://green-basket-eight-omega.vercel.app)

<br />

![Node.js](https://img.shields.io/badge/Node.js-ESM%20Serverless-22c55e?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-4.21-0ea5e9?style=for-the-badge&logo=express&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-Strict%20ESM-3b82f6?style=for-the-badge&logo=typescript&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-7.10-16a34a?style=for-the-badge&logo=mongodb&logoColor=white)
![BetterAuth](https://img.shields.io/badge/BetterAuth-OAuth%20%2B%20JWT-0284c7?style=for-the-badge)
![Stripe](https://img.shields.io/badge/Stripe-Checkout-635bff?style=for-the-badge&logo=stripe&logoColor=white)

<br />

[About](#about-greenbasket-api) • [3D Capabilities](#-3d-server-capabilities) • [3D Pipeline](#-3d-request--ai-pipeline) • [Tech Stack](#-tech-stack--packages-used) • [API Routes](#-api-endpoint-reference) • [Quick Start](#-quick-start)

</div>

---

## About GreenBasket API

**GreenBasket API** (`GreenBasket-API`) is the TypeScript + Express serverless engine powering [GreenBasket](https://green-basket-eight-omega.vercel.app).

| Pillar | Architecture Highlights |
| :--- | :--- |
| **RBAC & Auth Engine** | BetterAuth + Google OAuth PKCE (`login` & `register` intent), `scrypt` password hashing, HTTP/HTTPS-aware JWT cookies & cold-start session recovery |
| **Multi-Provider AI SSE** | Cascading `GROQ_API_KEY` → `GEMINI_API_KEY` (`gemini-3.5-flash-lite` native SSE with `thought` filtering) → `GROK_API_KEY` fallback + 30s cache |
| **Hybrid Persistence** | MongoDB Atlas sync & KPI aggregation pipelines with resilient local JSON fallback (`data/greenbasket.json`) |
| **Payments & Media** | Server-verified order pricing (`cart` & `buynow`), Stripe Checkout sessions, and magic-byte validated ImgBB uploads |

---

## 3D Server Capabilities

<div align="center">
  <img src="./docs/features-3d.svg" alt="GreenBasket Backend 3D Capability Matrix" width="100%" />
</div>

---

## 3D Request & AI Pipeline

<div align="center">
  <img src="./docs/architecture-3d.svg" alt="GreenBasket Backend 3D Service Topology" width="100%" />
</div>

---

## Tech Stack & Packages Used

Every runtime & dev tool used in `GreenBasket-API` (`package.json`):

| Category | Package | Version | Role in Backend |
| :--- | :--- | :--- | :--- |
| **Web Framework** | `express` | `^4.21.2` | REST API routing, SSE streams, rate limiting & security headers |
| **Database Driver** | `mongodb` | `^7.10.1` | Cloud persistence, store/admin KPI aggregations & notifications |
| **Authentication** | `better-auth` + `jsonwebtoken` | `^1.7.30` / `^9.0.3` | OAuth PKCE flows, signed JWTs & stateless session recovery |
| **Payments** | `stripe` | `^23.4.0` | Checkout Session creation & verified payment callbacks |
| **Media Upload** | `multer` + ImgBB | `^2.5.0` | Role-guarded multipart image validation & ImgBB hosting |
| **AI Assistant** | `@google/genai` + `fetch` SSE | `^2.4.0` | Real-time streaming AI concierge (`Groq` / `Gemini 3.5` / `Grok`) |
| **Security & Config** | `cors` + `dotenv` | `^2.8.6` / `^17.2.3` | Allowlisted origins, credential cookies & env management |
| **Test & Runtime** | `tsx` | `^4.21.0` | Fast TS dev execution & `15/15` automated `node:test` unit checks |

---

## Module Map

| File | Purpose |
| :--- | :--- |
| [`api/index.ts`](./api/index.ts) | Vercel serverless entry handler exporting the initialized Express app |
| [`server.ts`](./server.ts) | Main Express app: security headers, rate limiters, auth, catalog, orders, dashboards, uploads & `/api/ai/assistant*` |
| [`auth.ts`](./auth.ts) | BetterAuth handler, Google OAuth PKCE (`mode: 'login' \| 'register'`), `scrypt` hashing, cold-start JWT recovery & RBAC guards |
| [`proxy.ts`](./proxy.ts) | Unified router for `/api/stores*`, `/api/cart*`, `/api/notifications*` and `/api/proxy/*` |
| [`services.ts`](./services.ts) | Hedged AI SSE streaming (`Groq` → `Gemini 3.5 Flash Lite` native SSE → `Grok`), 30s query cache, Stripe, ImgBB & KPI helpers |
| [`db.ts`](./db.ts) | TypeScript schemas, 4 partner stores + seeded managers, 24 products, coupons, reviews & MongoDB/local JSON sync |
| [`pricing.ts`](./pricing.ts) | Server-authoritative discount math, coupon rules & password strength validation |
| [`analytics.test.ts`](./analytics.test.ts) & [`pricing.test.ts`](./pricing.test.ts) | Automated test suite (`15/15` passing) |

---

## API Endpoint Reference

<details>
<summary><b>Click to expand all 40+ REST, Proxy & Streaming Endpoints</b></summary>

| Domain | Routes |
| :--- | :--- |
| **Health & Config** | `GET /api/health`, `GET /api/auth/providers`, `GET /api/payments/config` |
| **Auth & Profile** | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/bootstrap`, `GET /api/auth/status`, `POST /api/auth/claim-admin`, `POST /api/auth/forgot-password`, `PATCH /api/profile`, `GET /api/auth/google/start`, `GET /api/auth/google/url`, `GET /auth/callback`, `ALL /api/better-auth/*` |
| **Storefront & Catalog** | `GET /api/storefront/summary`, `GET /api/stores`, `GET /api/stores/:id`, `GET /api/products`, `GET /api/products/featured`, `GET /api/products/deals`, `GET /api/products/suggestions`, `GET /api/products/:id`, `GET /api/products/:id/related`, `POST /api/products/:id/reviews`, `GET /api/coupons/active`, `POST /api/newsletter` |
| **Cart, Wishlist & Bell** | `GET/PUT /api/cart`, `GET /api/wishlist`, `POST /api/wishlist/toggle`, `POST /api/coupons/validate`, `/api/notifications*`, `/api/proxy/*` |
| **Orders & Stripe** | `POST /api/orders` (`source: 'cart' \| 'buynow'`), `GET /api/payments/stripe/success`, `/api/payments/fail`, `/api/payments/cancel`, `POST /api/payments/callback` |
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

## Security & Vercel Rules

- **Strict Role Isolation**: Store Manager endpoints filter strictly by `req.user.storeId`.
- **Zero Client Secret Exposure**: All API keys, Stripe secrets & Mongo URIs reside strictly in server environment variables.
- **Strict ESM Imports**: All relative TypeScript imports keep explicit `.js` suffixes (`./services.js`, `./db.js`) for Vercel Node ESM runtime compatibility.

## Quick Start

```bash
npm install
npm run dev      # Start local dev server (tsx ./index.ts)
npm run start    # Start production server (node --experimental-strip-types ./index.ts)
npm test         # Run analytics.test.ts + pricing.test.ts (15/15 tests)
```

---

<div align="center">

<a href="https://greenbasket-api-xi.vercel.app/api/health">
  <img src="./docs/footer-3d.svg" alt="GreenBasket API 3D Horizon Banner" width="100%" />
</a>

</div>
