# GreenBasket — Backend API Server

Express + TypeScript API powering the GreenBasket Smart Grocery Marketplace (`backend/`).

## Purpose
Provides authentication, RBAC-protected REST endpoints, MongoDB persistence (with automatic local JSON fallback in development), Stripe Checkout, ImgBB image uploads, dashboard analytics, and the server-side Google Gemini grocery assistant.

## File Overview
- `server.ts` — Express app setup, security headers, CORS allowlist, REST API routes, SSE streaming AI endpoint, and Vite/static serving.
- `auth.ts` — BetterAuth + Google OAuth, `scrypt` password hashing, JWT HttpOnly cookies, CSRF checks, `attachOptionalUser`, `requireAuth`, and `requireRole` middleware.
- `db.ts` — Shared TypeScript schemas, seed catalog (4 stores, 24 products, coupons, reviews), MongoDB sync, and MongoDB aggregation helpers for Admin & Store Manager analytics.
- `services.ts` — Stripe Checkout sessions, ImgBB file uploads, singleton Gemini AI client (`gemini-3.5-flash-lite` with `thinking_level: 'minimal'` + 30s starter query cache), and pure KPI/filtering helpers.
- `analytics.test.ts` — Unit tests for analytics aggregations and catalog filtering/pagination (`node:test`).

## Main API Groups
- **Auth**: `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, BetterAuth routes (`/api/auth/*`).
- **Storefront & Catalog**: `GET /api/storefront/summary`, `GET /api/stores`, `PATCH /api/stores/:id`, `GET /api/products`, `GET /api/products/deals`, `GET /api/products/suggestions`, `GET /api/products/:id`, `POST /api/products/:id/reviews`.
- **Cart, Wishlist & Coupons**: `GET/PUT /api/cart`, `GET /api/wishlist`, `POST /api/wishlist/toggle`, `GET /api/coupons/active`, `POST /api/coupons/validate`.
- **Orders & Payments**: `POST /api/orders`, `POST /api/payments/stripe/*`, `/api/payments/success`, `/api/payments/fail`, `/api/payments/cancel`.
- **Customer Dashboard**: `GET /api/customer/dashboard`, `PATCH /api/orders/:id/cancel`.
- **Store Manager Dashboard (Store-Isolated)**: `GET /api/manager/dashboard`, `POST /api/manager/products`, `PATCH /api/manager/products/:id`, `DELETE /api/manager/products/:id`, `PATCH /api/manager/orders/:id/status`.
- **Admin Dashboard**: `GET /api/admin/dashboard`, `PATCH /api/admin/managers/:id/toggle`, `POST /api/admin/coupons`.
- **Uploads & AI**: `POST /api/upload` (ImgBB, Manager/Admin only), `POST /api/ai/assistant`, `POST /api/ai/assistant/stream` (SSE).

## Security & Role Isolation
- All Store Manager queries and mutations filter strictly by `req.user.storeId`.
- All secrets (`GEMINI_API_KEY`, `STRIPE_SECRET_KEY`, `IMGBB_API_KEY`, `MONGODB_URI`, `JWT_SECRET`) stay strictly server-side.
- When `MONGODB_URI` is set, data loads from and persists to MongoDB, and Admin/Manager overview KPIs run via MongoDB aggregation pipelines. In production, always set `MONGODB_URI` so data never falls back to local `data/greenbasket.json`.

## Environment Variables (`backend/.env.example`)
- `PORT` (default `3000`)
- `MONGODB_URI`, `MONGODB_DB_NAME`
- `GEMINI_API_KEY`
- `IMGBB_API_KEY`
- `STRIPE_SECRET_KEY`
- `CLIENT_URL`, `SERVER_URL`, `FRONTEND_URL`, `APP_URL`
- `JWT_SECRET`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL`
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`
- `ADMIN_PASSCODE`

## Key npm Packages
- Runtime: `express`, `mongodb`, `better-auth`, `cors`, `dotenv`, `jsonwebtoken`, `multer`, `stripe`, `@google/genai`
- Dev: `tsx`, `@types/cors`, `@types/express`, `@types/jsonwebtoken`, `@types/multer`, `@types/node`

## Scripts
```bash
npm run dev      # Start dev server (tsx)
npm run start    # Start production server
npm test         # Run analytics & pagination unit tests
```
