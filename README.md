# GreenBasket API (Backend)

Node.js + Express + TypeScript backend powering the GreenBasket smart grocery marketplace.

## Persistence (Local Store by Default)
- **Zero-config local JSON store**: Uses `data/greenbasket.json` automatically when `MONGODB_URI` is unset.
- **Optional MongoDB sync**: Set `MONGODB_URI` and `MONGODB_DB_NAME` to load from and sync changes to MongoDB.

## Modules
- `server.ts` — Express API server (auth, stores, catalog, cart, wishlist, coupons, orders, Stripe, dashboards, AI assistant).
- `auth.ts` — Credentialed CORS allowlist, BetterAuth & optional Google OAuth, `scrypt` password hashing, JWT cookies (HTTP-safe in local dev, `Secure; SameSite=None; Partitioned` in production/HTTPS), CSRF check, and RBAC middleware.
- `db.ts` — Shared TypeScript models, initial seed data, atomic local JSON persistence, and optional MongoDB sync.
- `services.ts` — ImgBB image upload, Stripe Checkout session helpers, Gemini AI grocery assistant, KPI aggregations, and catalog filtering/pagination.
- `analytics.test.ts` — Unit tests for overview analytics and catalog filtering.

## Scripts
- `npm run dev` — Start the integrated Express + Vite server (`http://localhost:3000`).
- `npm start` — Start server using `tsx`.
- `npm test` — Run backend analytics unit tests.

## Environment Variables
Copy `.env.example` to `.env` and configure optional keys (`GEMINI_API_KEY`, `IMGBB_API_KEY`, `STRIPE_SECRET_KEY`, `MONGODB_URI`, `JWT_SECRET`, `BETTER_AUTH_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `ADMIN_PASSCODE`).
