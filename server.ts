/**
 * GreenBasket Express API Server
 *
 * Route map:
 * - Health & Public Config:  /api/health, /api/auth/providers, /api/payments/config
 * - Image Upload (ImgBB):    POST /api/upload (manager/admin only)
 * - Auth & Profile:          /api/auth/*, /api/better-auth/*, /api/profile
 * - Storefront & Catalog:    /api/storefront/summary, /api/stores, /api/products/*, /api/coupons/active
 * - Cart, Wishlist, Coupons: /api/cart, /api/wishlist, /api/coupons/validate
 * - Orders & Stripe:         /api/orders, /api/payments/*
 * - Role Dashboards:         /api/customer/*, /api/manager/*, /api/admin/*
 * - Groq / Grok AI Assistant: POST /api/ai/assistant, POST /api/ai/assistant/stream
 */

import crypto from 'node:crypto';
import zlib from 'node:zlib';
import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import dotenv from 'dotenv';
import { toNodeHandler, fromNodeHeaders } from 'better-auth/node';
import {
  attachOptionalUser,
  auth,
  clearSessionCookie,
  consumeGoogleOAuthState,
  createCorsMiddleware,
  createGoogleAuthUrl,
  exchangeGoogleCodeForProfile,
  getGoogleRedirectUri,
  hashPassword,
  isGoogleOAuthConfigured,
  OAUTH_STATE_COOKIE_NAME,
  parseCookieValue,
  renderOAuthCallbackHtml,
  requireAuth,
  requireRole,
  setSessionCookie,
  signAuthToken,
  verifyPassword,
  type AuthenticatedRequest,
} from './auth.js';
import {
  addNotificationForUser,
  aggregateAdminOverviewMongo,
  aggregateCustomerOverviewMongo,
  aggregateManagerOverviewMongo,
  findUserByEmailFromMongo,
  findUserByIdFromMongo,
  generateId,
  getCatalogRevision,
  getDb,
  getMongoDiagnostics,
  getStorageEngine,
  initDb,
  saveDb,
  saveDbAndSync,
  toPublicUser,
  type OrderRecord,
  type OrderStatus,
  type PaymentMethod,
  type ProductRecord,
  type PublicUser,
  type StoreRecord,
  type TransactionRecord,
  type UserRecord,
} from './db.js';
import { createProxyRouter } from './proxy.js';
import {
  aggregateAdminOverview,
  aggregateCategoryBreakdown,
  aggregateCustomerOverview,
  aggregateManagerOverview,
  aggregateSalesTrend,
  createStripeCheckoutSession,
  filterAndPaginateProducts,
  getAiProviderConfigs,
  getCallbackBaseUrls,
  hasValidImageMagicBytes,
  isAiAssistantConfigured,
  isImgbbConfigured,
  isStripeConfigured,
  prewarmAssistantCache,
  runGroceryAssistant,
  streamGroceryAssistant,
  uploadBufferToImgbb,
  verifyStripeCheckoutSession,
} from './services.js';
import {
  calculateOrderTotals,
  getEffectiveUnitPrice,
  validatePassword,
} from './pricing.js';
import multer from 'multer';

dotenv.config();

const ALLOWED_UPLOAD_MIMES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
]);

const uploadMiddleware = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter(_req, file, cb) {
    if (!ALLOWED_UPLOAD_MIMES.has(file.mimetype)) {
      cb(new Error('Only JPG, PNG, WebP, or GIF images are allowed.'));
      return;
    }
    cb(null, true);
  },
});

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const SAFE_IMAGE_DATA_URL = /^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
const MAX_DATA_URL_LENGTH = 2_800_000;

function isSafeHttpUrl(url: string): boolean {
  if (!url) return true;
  if (SAFE_IMAGE_DATA_URL.test(url)) {
    return url.length <= MAX_DATA_URL_LENGTH;
  }
  if (url.startsWith('/') && !url.startsWith('//')) return true;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export async function createApp(): Promise<express.Express> {
  await initDb();

  const app = express();
  app.set('trust proxy', 1);

  // Explicit credentialed CORS allowlist (never wildcard '*' with credentials)
  app.use(createCorsMiddleware());

  // Mount BetterAuth routes BEFORE express.json() so raw request bodies are handled by BetterAuth
  app.all('/api/better-auth/*', toNodeHandler(auth));

  app.use(express.json({ limit: '5mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));
  app.use(
    '/src/assets/images',
    express.static(path.resolve(process.cwd(), 'frontend', 'src', 'assets', 'images'), {
      maxAge: '1d',
      setHeaders(res) {
        res.setHeader('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
      },
    })
  );
  app.use('/api', (req, res, next) => {
    const startNs = process.hrtime.bigint();
    const originalEnd = res.end.bind(res);
    res.end = ((...args: Parameters<typeof res.end>) => {
      if (!res.headersSent) {
        const ms = Number(process.hrtime.bigint() - startNs) / 1_000_000;
        res.setHeader('Server-Timing', `api;dur=${ms.toFixed(2)}`);
      }
      return originalEnd(...args);
    }) as typeof res.end;

    // Lightweight built-in gzip compression for API JSON payloads >= 1 KB (skips SSE streams)
    if (
      req.method !== 'HEAD' &&
      req.path !== '/ai/assistant/stream' &&
      /\bgzip\b/i.test(String(req.headers['accept-encoding'] || ''))
    ) {
      const originalJson = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (
          res.headersSent ||
          res.statusCode === 204 ||
          res.statusCode === 304 ||
          res.getHeader('Content-Encoding')
        ) {
          return originalJson(body);
        }
        const payload = JSON.stringify(body);
        if (!payload || Buffer.byteLength(payload, 'utf8') < 1024) {
          return originalJson(body);
        }
        const compressed = zlib.gzipSync(Buffer.from(payload, 'utf8'), { level: 6 });
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Encoding', 'gzip');
        res.setHeader('Content-Length', String(compressed.length));
        res.append('Vary', 'Accept-Encoding');
        return res.send(compressed);
      }) as typeof res.json;
    }

    next();
  });
  app.use('/api', attachOptionalUser);

  // Lightweight sliding-window rate limiter (protects AI & auth bursts)
  const createRateLimiter = (maxRequests: number, windowMs: number) => {
    const hits = new Map<string, { count: number; resetAt: number }>();
    return (req: express.Request, res: express.Response, next: express.NextFunction) => {
      const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
      const key = `${req.path}:${ip}`;
      const now = Date.now();
      const entry = hits.get(key);
      if (!entry || entry.resetAt <= now) {
        hits.set(key, { count: 1, resetAt: now + windowMs });
        next();
        return;
      }
      if (entry.count >= maxRequests) {
        res.setHeader('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
        res.status(429).json({ message: 'Too many requests. Please wait a moment and try again.' });
        return;
      }
      entry.count += 1;
      next();
    };
  };
  const aiRateLimiter = createRateLimiter(25, 60_000);
  const newsletterSubscribers = new Set<string>();

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    const db = getDb();
    const mongo = getMongoDiagnostics();
    res.json({
      ok: true,
      service: 'GreenBasket API',
      authEngine: 'BetterAuth + JWT Session',
      storageEngine: getStorageEngine(),
      ...mongo,
      aiConfigured: isAiAssistantConfigured(),
      aiProviders: getAiProviderConfigs().map((p) => p.provider),
      products: db.products.length,
      stores: db.stores.length,
      counts: {
        users: db.users.length,
        stores: db.stores.length,
        products: db.products.length,
        orders: db.orders.length,
        coupons: db.coupons.length,
        reviews: db.reviews.length,
      },
    });
  });

  // Expose non-secret auth capabilities for client Google Sign-In routing
  app.get('/api/auth/providers', (_req, res) => {
    res.json({
      betterAuthBasePath: '/api/better-auth',
      googleOAuthConfigured: isGoogleOAuthConfigured(),
      googleRedirectUri: getGoogleRedirectUri(),
    });
  });

  // First-party top-level popup entry for Google OAuth 2.0 (works even when iframe cookies are blocked)
  app.get('/api/auth/google/start', (req, res) => {
    const rawOpenerOrigin = typeof req.query.openerOrigin === 'string' ? req.query.openerOrigin : undefined;
    if (!isGoogleOAuthConfigured()) {
      res.status(503).type('html').send(
        renderOAuthCallbackHtml(
          false,
          'Google Sign-In is not configured on this server yet. Please add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.',
          { targetOrigin: rawOpenerOrigin }
        )
      );
      return;
    }
    const role = req.query.role === 'manager' ? 'manager' : 'customer';
    const mode = req.query.mode === 'register' ? 'register' : 'login';
    const { url, nonce, redirectUri } = createGoogleAuthUrl(role, rawOpenerOrigin, mode);
    const cookieAttrs = redirectUri.startsWith('https://') ? '; Secure; SameSite=None' : '; SameSite=Lax';
    res.setHeader(
      'Set-Cookie',
      `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(nonce)}; Path=/; Max-Age=600; HttpOnly${cookieAttrs}`
    );
    res.redirect(302, url);
  });

  // Popup-safe Google OAuth 2.0 URL endpoint (PKCE + browser-bound CSRF state cookie)
  app.get('/api/auth/google/url', (req, res) => {
    if (!isGoogleOAuthConfigured()) {
      res.status(503).json({
        message: 'Google OAuth is not configured yet on the server.',
      });
      return;
    }
    const role = req.query.role === 'manager' ? 'manager' : 'customer';
    const mode = req.query.mode === 'register' ? 'register' : 'login';
    const rawOpenerOrigin = typeof req.query.openerOrigin === 'string' ? req.query.openerOrigin : undefined;
    const { url, nonce, redirectUri } = createGoogleAuthUrl(role, rawOpenerOrigin, mode);
    const cookieAttrs = redirectUri.startsWith('https://') ? '; Secure; SameSite=None' : '; SameSite=Lax';
    res.setHeader(
      'Set-Cookie',
      `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(nonce)}; Path=/; Max-Age=600; HttpOnly${cookieAttrs}`
    );
    res.json({ url, redirectUri });
  });

  // Google OAuth 2.0 callback handler (registered with and without trailing slash)
  app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
    const cookieAttrs = getGoogleRedirectUri().startsWith('https://') ? '; Secure; SameSite=None' : '; SameSite=Lax';
    const clearStateCookieHeader = `${OAUTH_STATE_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly${cookieAttrs}`;
    const errorParam = typeof req.query.error === 'string' ? req.query.error : undefined;
    const code = typeof req.query.code === 'string' ? req.query.code : undefined;
    const state = typeof req.query.state === 'string' ? req.query.state : undefined;
    const nonceCookie = parseCookieValue(req.headers.cookie, OAUTH_STATE_COOKIE_NAME);

    res.setHeader('Set-Cookie', clearStateCookieHeader);

    if (errorParam) {
      res.status(400).type('html').send(
        renderOAuthCallbackHtml(false, errorParam === 'access_denied' ? 'Google sign-in was cancelled.' : errorParam)
      );
      return;
    }

    const pending = consumeGoogleOAuthState(state, nonceCookie);
    if (!code || !pending) {
      res.status(400).type('html').send(
        renderOAuthCallbackHtml(false, 'Invalid or expired Google sign-in session. Please try again.')
      );
      return;
    }

    try {
      const profile = await exchangeGoogleCodeForProfile({
        code,
        codeVerifier: pending.codeVerifier,
        redirectUri: pending.redirectUri,
      });

      const db = getDb();
      const normalizedGoogleEmail = profile.email.trim().toLowerCase();
      let user =
        (await findUserByEmailFromMongo(normalizedGoogleEmail)) ||
        db.users.find((u) => u.email.toLowerCase() === normalizedGoogleEmail);
      if (user && pending.mode === 'register') {
        res.status(409).type('html').send(
          renderOAuthCallbackHtml(
            false,
            'An account with this Gmail already exists. Please log in instead.',
            { targetOrigin: pending.openerOrigin }
          )
        );
        return;
      }
      let createdStore: StoreRecord | undefined;
      const nowIso = new Date().toISOString();
      if (!user) {
        let storeId: string | undefined;
        let storeName: string | undefined;
        const userId = generateId('user_google');
        if (pending.role === 'manager') {
          const baseSlug = profile.name
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-+|-+$/g, '') || 'partner';
          const store: StoreRecord = {
            _id: generateId('store'),
            name: `${profile.name}'s Fresh Store`,
            slug: `${baseSlug}-store-${Date.now().toString(36).slice(-4)}`,
            neighborhood: 'Partner District',
            description: 'Neighborhood grocery partner.',
            deliveryEta: '35–50 min',
            rating: 4.8,
            managerId: userId,
            isActive: true,
          };
          db.stores.push(store);
          createdStore = store;
          storeId = store._id;
          storeName = store.name;
        }
        user = {
          _id: userId,
          name: profile.name,
          email: normalizedGoogleEmail,
          passwordHash: '',
          photoUrl: isSafeHttpUrl(profile.photoUrl) ? profile.photoUrl : '',
          role: pending.role,
          storeId,
          storeName,
          isActive: true,
          createdAt: nowIso,
          lastLoginAt: nowIso,
        };
        db.users.push(user);
        await saveDbAndSync(db, { user, store: createdStore });
      } else {
        // Keep existing role/name intact; fill Google avatar if missing and record last login
        if (!user.photoUrl && profile.photoUrl && isSafeHttpUrl(profile.photoUrl)) {
          user.photoUrl = profile.photoUrl;
        }
        user.lastLoginAt = nowIso;
        await saveDbAndSync(db, { user });
      }

      if (!user.isActive) {
        res.status(403).type('html').send(
          renderOAuthCallbackHtml(false, 'Your account has been deactivated. Contact an administrator.', {
            targetOrigin: pending.openerOrigin,
          })
        );
        return;
      }

      const publicUser = toPublicUser(user);
      const token = signAuthToken(publicUser);
      res.setHeader('Set-Cookie', [
        clearStateCookieHeader,
        `gb_session=${encodeURIComponent(token)}; Path=/; Max-Age=${7 * 24 * 3600}; HttpOnly${cookieAttrs}`,
      ]);
      res.type('html').send(
        renderOAuthCallbackHtml(true, undefined, {
          targetOrigin: pending.openerOrigin,
          token,
          user: publicUser,
        })
      );
    } catch (err) {
      console.error('Google OAuth callback error:', err);
      res.status(500).type('html').send(
        renderOAuthCallbackHtml(false, (err as Error).message || 'Google sign-in failed.', {
          targetOrigin: pending.openerOrigin,
        })
      );
    }
  });

  // Expose non-secret payment & upload configuration flags
  app.get('/api/payments/config', (_req, res) => {
    res.json({
      imgbbConfigured: isImgbbConfigured(),
      stripeConfigured: isStripeConfigured(),
    });
  });

  // Protected ImgBB Image Upload (Store Manager / Admin only)
  app.post(
    '/api/upload',
    requireAuth,
    requireRole('manager', 'admin'),
    (req: AuthenticatedRequest, res) => {
      uploadMiddleware.single('image')(req, res, async (multerErr) => {
        if (multerErr) {
          const message =
            multerErr instanceof multer.MulterError && multerErr.code === 'LIMIT_FILE_SIZE'
              ? 'Image file is too large. Maximum allowed size is 5 MB.'
              : (multerErr as Error).message || 'Invalid image upload.';
          res.status(400).json({ message });
          return;
        }
        const file = req.file;
        if (!file) {
          res.status(400).json({ message: 'Please select an image file to upload.' });
          return;
        }
        if (!hasValidImageMagicBytes(file.buffer, file.mimetype)) {
          res.status(400).json({
            message: 'Uploaded file does not match a supported image format (JPG, PNG, WebP, GIF).',
          });
          return;
        }
        if (!isImgbbConfigured()) {
          res.status(503).json({
            message:
              'Image upload is not configured yet (IMGBB_API_KEY is missing on the server). You can paste an Image URL or pick a preset.',
          });
          return;
        }
        try {
          const uploaded = await uploadBufferToImgbb({
            buffer: file.buffer,
            originalName: file.originalname,
          });
          res.json({
            url: uploaded.url,
            display_url: uploaded.display_url,
          });
        } catch (err) {
          const status = (err as { statusCode?: number }).statusCode || 502;
          res.status(status).json({
            message: (err as Error).message || 'Failed to upload image to ImgBB.',
          });
        }
      });
    }
  );

  // -------------------------------------------------------------------------
  // Authentication & Account Routes
  // -------------------------------------------------------------------------

  // Auth status (including whether Admin has been claimed yet)
  app.get('/api/auth/status', (_req, res) => {
    const db = getDb();
    const adminExists = db.users.some((u) => u.role === 'admin');
    const envAdminConfigured = Boolean(process.env.ADMIN_PASSCODE?.trim());
    res.json({
      adminClaimed: adminExists || envAdminConfigured,
      envAdminConfigured,
    });
  });

  app.get('/api/auth/me', (req: AuthenticatedRequest, res) => {
    res.json({ user: req.user ?? null });
  });

  // Combined auth bootstrap endpoint (1 round-trip instead of 3 on page reload)
  app.get('/api/auth/bootstrap', (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const adminExists = db.users.some((u) => u.role === 'admin');
    const envAdminConfigured = Boolean(process.env.ADMIN_PASSCODE?.trim());
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      user: req.user ?? null,
      adminClaimed: adminExists || envAdminConfigured,
      googleOAuthConfigured: isGoogleOAuthConfigured(),
    });
  });

  // One-time Admin bootstrap/claim when ADMIN_PASSCODE env var is unset and no admin exists yet
  app.post('/api/auth/claim-admin', async (req, res) => {
    const db = getDb();
    if (process.env.ADMIN_PASSCODE?.trim()) {
      res.status(403).json({ message: 'Admin account setup is disabled.' });
      return;
    }
    if (db.users.some((u) => u.role === 'admin')) {
      res.status(409).json({ message: 'Administrator account has already been configured.' });
      return;
    }

    const { name, email, password } = req.body ?? {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanName = String(name || 'Platform Administrator').trim();
    const cleanPass = String(password || '');

    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ message: 'Please provide a valid admin email address.' });
      return;
    }
    const check = validatePassword(cleanPass);
    if (!check.valid) {
      res.status(400).json({ message: check.errors[0] });
      return;
    }
    if (db.users.some((u) => u.email.toLowerCase() === cleanEmail)) {
      res.status(409).json({ message: 'An account with this email already exists.' });
      return;
    }

    const nowIso = new Date().toISOString();
    const adminUser: UserRecord = {
      _id: generateId('user_admin'),
      name: cleanName,
      email: cleanEmail,
      passwordHash: hashPassword(cleanPass),
      photoUrl: '',
      role: 'admin',
      isActive: true,
      createdAt: nowIso,
      lastLoginAt: nowIso,
    };
    db.users.push(adminUser);
    await saveDbAndSync(db, { user: adminUser });

    const publicUser = toPublicUser(adminUser);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token);
    res.status(201).json({ user: publicUser, token });
  });

  // Register (Normal User or Store Manager) — saves immediately to MongoDB & signs user in
  app.post('/api/auth/register', async (req, res) => {
    const db = getDb();
    const { name, email, photoUrl, password, role, storeName, autoSignIn } = req.body ?? {};
    const shouldAutoSignIn = autoSignIn !== false;

    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPhoto = String(photoUrl || '').trim();
    const cleanPassword = String(password || '');
    const rawRole = role === undefined || role === '' ? 'customer' : String(role).trim().toLowerCase();

    if (rawRole !== 'customer' && rawRole !== 'manager') {
      res.status(400).json({ message: 'Invalid role selected. Choose Customer or Store Manager.' });
      return;
    }
    const selectedRole: 'customer' | 'manager' = rawRole;

    if (!cleanName || cleanName.length < 2) {
      res.status(400).json({ message: 'Full name must be at least 2 characters.' });
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ message: 'Please enter a valid email address.' });
      return;
    }
    if (cleanPhoto && !isSafeHttpUrl(cleanPhoto)) {
      res.status(400).json({ message: 'Photo URL must be a valid http(s) URL.' });
      return;
    }
    const pwCheck = validatePassword(cleanPassword);
    if (!pwCheck.valid) {
      res.status(400).json({ message: pwCheck.errors[0], errors: pwCheck.errors });
      return;
    }
    const existingUser =
      (await findUserByEmailFromMongo(cleanEmail)) ||
      db.users.find((u) => u.email.toLowerCase() === cleanEmail);
    if (existingUser) {
      res.status(409).json({ message: 'An account with this email already exists. Please sign in.' });
      return;
    }

    if (selectedRole === 'manager') {
      const requestedStoreName = String(storeName || '').trim();
      if (requestedStoreName.length < 2) {
        res.status(400).json({ message: 'Store name must be at least 2 characters for Store Manager accounts.' });
        return;
      }
      const baseSlug =
        requestedStoreName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '') || 'partner-store';
      const uniqueSlug = db.stores.some((s) => s.slug === baseSlug)
        ? `${baseSlug}-${Date.now().toString(36).slice(-4)}`
        : baseSlug;

      const userId = generateId('user');
      const newStore: StoreRecord = {
        _id: generateId('store'),
        name: requestedStoreName,
        slug: uniqueSlug,
        neighborhood: 'Local Partner Store',
        description: 'Fresh neighborhood grocery partner on GreenBasket.',
        deliveryEta: '35–50 min',
        rating: 4.8,
        managerId: userId,
        isActive: true,
      };
      db.stores.push(newStore);

      const nowIso = new Date().toISOString();
      const newUser: UserRecord = {
        _id: userId,
        name: cleanName,
        email: cleanEmail,
        passwordHash: hashPassword(cleanPassword),
        photoUrl: cleanPhoto,
        role: 'manager',
        storeId: newStore._id,
        storeName: newStore.name,
        isActive: true,
        createdAt: nowIso,
        lastLoginAt: nowIso,
      };
      db.users.push(newUser);
      try {
        await saveDbAndSync(db, { user: newUser, store: newStore });
      } catch (err) {
        db.users = db.users.filter((u) => u._id !== newUser._id);
        db.stores = db.stores.filter((s) => s._id !== newStore._id);
        throw err;
      }

      const publicUser = toPublicUser(newUser);
      if (shouldAutoSignIn) {
        const token = signAuthToken(publicUser);
        setSessionCookie(res, token, req);
        res.status(201).json({
          message: 'Store Manager account created successfully!',
          user: publicUser,
          token,
        });
      } else {
        res.status(201).json({
          message: 'Store Manager account created successfully! Please sign in.',
          user: publicUser,
        });
      }
      return;
    }

    const nowIso = new Date().toISOString();
    const newCustomer: UserRecord = {
      _id: generateId('user'),
      name: cleanName,
      email: cleanEmail,
      passwordHash: hashPassword(cleanPassword),
      photoUrl: cleanPhoto,
      role: 'customer',
      isActive: true,
      createdAt: nowIso,
      lastLoginAt: nowIso,
    };
    db.users.push(newCustomer);
    try {
      await saveDbAndSync(db, { user: newCustomer });
    } catch (err) {
      db.users = db.users.filter((u) => u._id !== newCustomer._id);
      throw err;
    }

    const publicUser = toPublicUser(newCustomer);
    if (shouldAutoSignIn) {
      const token = signAuthToken(publicUser);
      setSessionCookie(res, token, req);
      res.status(201).json({
        message: 'Account created successfully!',
        user: publicUser,
        token,
      });
    } else {
      res.status(201).json({
        message: 'Account created successfully! Please sign in.',
        user: publicUser,
      });
    }
  });

  // Login (Email + Password) — strictly requires a registered account
  app.post('/api/auth/login', async (req, res) => {
    const db = getDb();
    const { email, password } = req.body ?? {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPassword = String(password || '');

    if (!cleanEmail || !cleanPassword) {
      res.status(400).json({ message: 'Email and password are required.' });
      return;
    }

    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    const envAdminEmail = process.env.ADMIN_EMAIL?.trim().toLowerCase() || '';
    const existing =
      (await findUserByEmailFromMongo(cleanEmail)) ||
      db.users.find((u) => u.email.toLowerCase() === cleanEmail);
    const nowIso = new Date().toISOString();

    const passcodeMatches = Boolean(
      envPasscode &&
        crypto.timingSafeEqual(
          crypto.createHash('sha256').update(cleanPassword).digest(),
          crypto.createHash('sha256').update(envPasscode).digest()
        )
    );
    const adminEmailAllowed = !envAdminEmail || cleanEmail === envAdminEmail;

    if (envPasscode && passcodeMatches && adminEmailAllowed && (!existing || existing.role === 'admin')) {
      let adminUser = existing;
      if (!adminUser) {
        adminUser = {
          _id: generateId('user_admin'),
          name: 'Platform Administrator',
          email: cleanEmail,
          passwordHash: hashPassword(envPasscode),
          photoUrl: '',
          role: 'admin',
          isActive: true,
          createdAt: nowIso,
          lastLoginAt: nowIso,
        };
        db.users.push(adminUser);
      } else {
        adminUser.lastLoginAt = nowIso;
      }
      await saveDbAndSync(db, { user: adminUser });
      const publicUser = toPublicUser(adminUser);
      const token = signAuthToken(publicUser);
      setSessionCookie(res, token, req);
      res.json({ user: publicUser, token });
      return;
    }

    if (!existing) {
      res.status(401).json({
        message: 'No account found with this email. Please create an account first.',
      });
      return;
    }
    if (!existing.passwordHash) {
      res.status(401).json({
        message: 'This account uses Google Sign-In. Please click "Continue with Google".',
      });
      return;
    }
    if (!verifyPassword(cleanPassword, existing.passwordHash)) {
      res.status(401).json({ message: 'Invalid email or password.' });
      return;
    }
    if (!existing.isActive) {
      res.status(403).json({ message: 'Your account has been deactivated. Contact an administrator.' });
      return;
    }

    existing.lastLoginAt = nowIso;
    await saveDbAndSync(db, { user: existing });

    const publicUser = toPublicUser(existing);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token, req);
    res.json({ user: publicUser, token });
  });

  // Demo quick sign-in disabled — real registration or Google Sign-In is required
  app.post('/api/auth/demo-login', (_req, res) => {
    res.status(403).json({
      message: 'Demo login is disabled. Please create an account or sign in with Google.',
    });
  });

  // Disable fake/demo Google login fallback so "Continue with Google" always uses real Google OAuth
  app.post('/api/auth/google', (_req, res) => {
    if (isGoogleOAuthConfigured()) {
      res.status(403).json({
        message: 'Please use the Google Sign-In popup to continue.',
      });
      return;
    }
    res.status(503).json({
      message:
        'Google Sign-In is not configured on this server yet. Please add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in environment variables, or use email and password login.',
    });
  });

  const pendingPasswordResets = new Map<string, { email: string; expiresAt: number }>();

  app.post('/api/auth/forgot-password', (req, res) => {
    const db = getDb();
    const cleanEmail = String(req.body?.email || '').trim().toLowerCase();
    const newPassword = String(req.body?.newPassword || '');
    const resetToken = typeof req.body?.resetToken === 'string' ? req.body.resetToken.trim() : '';

    if (!cleanEmail) {
      res.status(400).json({ message: 'Please enter your account email address.' });
      return;
    }

    // Purge expired reset tokens
    const now = Date.now();
    for (const [k, v] of pendingPasswordResets.entries()) {
      if (v.expiresAt <= now) pendingPasswordResets.delete(k);
    }

    const user = db.users.find((u) => u.email.toLowerCase() === cleanEmail);
    if (!user) {
      res.json({ message: 'If an account matches that email, password reset instructions have been processed.' });
      return;
    }
    if (user.role === 'admin') {
      res.status(403).json({
        message: 'Administrator passwords cannot be reset from this form. Contact your system owner.',
      });
      return;
    }

    if (newPassword) {
      const entry = resetToken ? pendingPasswordResets.get(resetToken) : undefined;
      if (!entry || entry.email !== cleanEmail || entry.expiresAt <= now) {
        res.status(400).json({ message: 'Reset session expired or invalid. Please verify your email again.' });
        return;
      }
      const check = validatePassword(newPassword);
      if (!check.valid) {
        res.status(400).json({ message: check.errors[0] });
        return;
      }
      pendingPasswordResets.delete(resetToken);
      user.passwordHash = hashPassword(newPassword);
      saveDb(db);
      res.json({ message: 'Your password has been updated. You can now log in.' });
      return;
    }

    const issuedToken = crypto.randomBytes(24).toString('hex');
    pendingPasswordResets.set(issuedToken, { email: cleanEmail, expiresAt: now + 10 * 60 * 1000 });
    res.json({
      message: 'Account verified. Enter your new password below to complete the reset.',
      canReset: true,
      resetToken: issuedToken,
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    const cookieHeader = String(req.headers.cookie || '');
    const hasBetterAuthCookie = /(?:^|;\s*)(?:__Secure-)?better-auth\.session_token=/i.test(cookieHeader);

    clearSessionCookie(res, req);
    res.json({ ok: true });

    if (hasBetterAuthCookie) {
      void auth.api.signOut({ headers: fromNodeHeaders(req.headers) }).catch(() => {
        // Ignore if BetterAuth session was already expired or unavailable
      });
    }
  });

  // Update own profile
  app.patch('/api/profile', requireAuth, async (req: AuthenticatedRequest, res) => {
    const db = getDb();
    let user = db.users.find((u) => u._id === req.user!._id);
    if (!user) {
      user = (await findUserByIdFromMongo(req.user!._id)) ?? undefined;
    }
    if (!user) {
      res.status(404).json({ message: 'User not found.' });
      return;
    }
    const { name, photoUrl, coverPhotoUrl, phone, address } = req.body ?? {};
    if (typeof name === 'string' && name.trim().length >= 2) user.name = name.trim();
    if (typeof photoUrl === 'string') {
      if (!isSafeHttpUrl(photoUrl.trim())) {
        res.status(400).json({ message: 'Photo URL must be a valid http(s) URL or local path.' });
        return;
      }
      user.photoUrl = photoUrl.trim();
    }
    if (typeof coverPhotoUrl === 'string') {
      if (!isSafeHttpUrl(coverPhotoUrl.trim())) {
        res.status(400).json({ message: 'Cover photo URL must be a valid http(s) URL or local path.' });
        return;
      }
      user.coverPhotoUrl = coverPhotoUrl.trim();
    }
    if (typeof phone === 'string') user.phone = phone.trim();
    if (typeof address === 'string') user.address = address.trim();
    await saveDbAndSync(db, { user });
    const publicUser = toPublicUser(user);
    const refreshedToken = signAuthToken(publicUser);
    setSessionCookie(res, refreshedToken, req);
    res.json({ user: publicUser, token: refreshedToken });
  });

  // -------------------------------------------------------------------------
  // Public Stores, Fast Summary & Product Catalog (Revision-Keyed Cache)
  // -------------------------------------------------------------------------

  interface CatalogSnapshot {
    revision: number;
    productById: Map<string, ProductRecord>;
    storeById: Map<string, StoreRecord>;
    activeStores: StoreRecord[];
    featuredProducts: ProductRecord[];
    offerProducts: ProductRecord[];
    categories: Array<{ name: string; count: number; imageUrl: string }>;
    activeCoupons: Array<{
      code: string;
      discountPercent: number;
      minOrderAmount: number;
      expiresAt: string;
    }>;
    stats: {
      totalProducts: number;
      totalStores: number;
      inStockCount: number;
      discountedCount: number;
      totalReviews: number;
    };
    etag: string;
    summaryJson: string;
    storesJson: string;
    couponsJson: string;
    featuredJson: string;
    dealsJson: string;
  }

  let catalogSnapshotCache: CatalogSnapshot | null = null;
  const productDetailJsonCache = new Map<string, { revision: number; etag: string; json: string }>();
  const getCatalogSnapshot = (): CatalogSnapshot => {
    const rev = getCatalogRevision();
    if (catalogSnapshotCache && catalogSnapshotCache.revision === rev) {
      return catalogSnapshotCache;
    }
    const db = getDb();
    const productById = new Map<string, ProductRecord>();
    const storeById = new Map<string, StoreRecord>();
    const activeStores = db.stores.filter((s) => s.isActive);
    for (const s of db.stores) storeById.set(s._id, s);
    for (const p of db.products) productById.set(p._id, p);

    const catMap = new Map<string, { count: number; imageUrl: string }>();
    let inStockCount = 0;
    const discounted: ProductRecord[] = [];
    const nonDiscounted: ProductRecord[] = [];

    for (const p of db.products) {
      if (p.stock > 0) inStockCount += 1;
      const existing = catMap.get(p.category);
      if (existing) {
        existing.count += 1;
      } else {
        catMap.set(p.category, { count: 1, imageUrl: p.imageUrl });
      }
      if (p.discountedPrice !== null && p.discountedPrice < p.regularPrice) {
        discounted.push(p);
      } else {
        nonDiscounted.push(p);
      }
    }

    discounted.sort((a, b) => {
      const pctA = ((a.regularPrice - (a.discountedPrice ?? a.regularPrice)) / a.regularPrice) * 100;
      const pctB = ((b.regularPrice - (b.discountedPrice ?? b.regularPrice)) / b.regularPrice) * 100;
      return pctB - pctA;
    });

    const featuredPool = [
      ...db.products.filter((p) => p.isFeatured),
      ...nonDiscounted.filter((p) => !p.isFeatured),
      ...discounted.filter((p) => !p.isFeatured),
    ];
    const featuredProducts = featuredPool.slice(0, 4);
    const featuredIds = new Set(featuredProducts.map((p) => p._id));
    const offerProducts = discounted.filter((p) => !featuredIds.has(p._id)).slice(0, 8);

    const now = Date.now();
    const activeCoupons = db.coupons
      .filter(
        (c) =>
          c.isActive &&
          c.usedCount < c.maxUses &&
          new Date(c.expiresAt).getTime() > now
      )
      .sort((a, b) => a.minOrderAmount - b.minOrderAmount)
      .map((c) => ({
        code: c.code,
        discountPercent: c.discountPercent,
        minOrderAmount: c.minOrderAmount,
        expiresAt: c.expiresAt,
      }));

    const categories = Array.from(catMap.entries())
      .map(([name, info]) => ({ name, count: info.count, imageUrl: info.imageUrl }))
      .sort((a, b) => b.count - a.count);

    const stats = {
      totalProducts: db.products.length,
      totalStores: activeStores.length,
      inStockCount,
      discountedCount: discounted.length,
      totalReviews: db.reviews.length,
    };

    const etag = `W/"cat-${rev}"`;
    productDetailJsonCache.clear();

    catalogSnapshotCache = {
      revision: rev,
      productById,
      storeById,
      activeStores,
      featuredProducts,
      offerProducts,
      categories,
      activeCoupons,
      stats,
      etag,
      summaryJson: JSON.stringify({
        featuredProducts,
        offerProducts,
        stores: activeStores,
        categories,
        activeCoupons,
        stats,
      }),
      storesJson: JSON.stringify({ stores: activeStores }),
      couponsJson: JSON.stringify({ coupons: activeCoupons }),
      featuredJson: JSON.stringify({ items: featuredProducts }),
      dealsJson: JSON.stringify({ items: offerProducts }),
    };
    return catalogSnapshotCache;
  };

  const setPublicCache = (res: express.Response, seconds = 30) => {
    res.setHeader('Cache-Control', `public, max-age=${seconds}, stale-while-revalidate=${seconds * 4}`);
  };

  const sendCachedJson = (
    req: express.Request,
    res: express.Response,
    etag: string,
    jsonBody: string,
    seconds = 30
  ) => {
    res.setHeader('ETag', etag);
    setPublicCache(res, seconds);
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(jsonBody);
  };

  // Single batched endpoint powering HomePage & Footer in <0.5ms (pre-serialized + ETag)
  app.get('/api/storefront/summary', (req, res) => {
    const snap = getCatalogSnapshot();
    sendCachedJson(req, res, snap.etag, snap.summaryJson, 30);
  });

  app.get('/api/coupons/active', (req, res) => {
    const snap = getCatalogSnapshot();
    sendCachedJson(req, res, `W/"cpn-${snap.revision}"`, snap.couponsJson, 45);
  });

  app.post('/api/newsletter', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ message: 'Please enter a valid email address.' });
      return;
    }
    if (newsletterSubscribers.has(email)) {
      res.json({ ok: true, alreadySubscribed: true, message: 'You are already on our fresh harvest list!' });
      return;
    }
    newsletterSubscribers.add(email);
    res.status(201).json({
      ok: true,
      alreadySubscribed: false,
      message: 'Welcome to GreenBasket! Use code GREEN10 for 10% off your first basket.',
      welcomeCode: 'GREEN10',
    });
  });

  // Partner Store Profile & Notifications Proxy (backend/proxy.ts)
  app.use(
    '/api',
    createProxyRouter({
      getCatalogSnapshot,
      sendCachedJson,
      isSafeHttpUrl,
    })
  );

  // Products catalog with advanced search, filtering & optional limit ("all" returns full catalog)
  app.get('/api/products', (req, res) => {
    const db = getDb();
    const rawLimit = typeof req.query.limit === 'string' ? req.query.limit : '';
    const parsedLimit =
      rawLimit === 'all'
        ? Math.max(1, db.products.length)
        : req.query.limit
        ? Math.min(200, Math.max(1, Number(req.query.limit) || 100))
        : Math.max(1, db.products.length);

    const result = filterAndPaginateProducts(db.products, {
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      category: typeof req.query.category === 'string' ? req.query.category : undefined,
      storeId: typeof req.query.storeId === 'string' ? req.query.storeId : undefined,
      inStockOnly: req.query.inStockOnly === 'true',
      discountedOnly: req.query.discountedOnly === 'true',
      minPrice: req.query.minPrice ? Number(req.query.minPrice) : undefined,
      maxPrice: req.query.maxPrice ? Number(req.query.maxPrice) : undefined,
      sort: (req.query.sort as 'featured' | 'price-asc' | 'price-desc' | 'discount-desc') || 'featured',
      page: req.query.page ? Number(req.query.page) : 1,
      limit: parsedLimit,
    });
    setPublicCache(res, 15);
    res.json(result);
  });

  app.get('/api/products/featured', (req, res) => {
    const snap = getCatalogSnapshot();
    sendCachedJson(req, res, `W/"feat-${snap.revision}"`, snap.featuredJson, 30);
  });

  app.get('/api/products/deals', (req, res) => {
    const snap = getCatalogSnapshot();
    sendCachedJson(req, res, `W/"deal-${snap.revision}"`, snap.dealsJson, 30);
  });

  app.get('/api/products/suggestions', (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase();
    const snap = getCatalogSnapshot();
    const db = getDb();
    if (!q) {
      setPublicCache(res, 20);
      res.json({
        products: snap.featuredProducts.slice(0, 4).map((p) => ({
          _id: p._id,
          name: p.name,
          category: p.category,
          imageUrl: p.imageUrl,
          price: getEffectiveUnitPrice(p),
        })),
        categories: snap.categories.slice(0, 5).map((c) => c.name),
        stores: snap.activeStores.map((s) => ({ _id: s._id, name: s.name })),
      });
      return;
    }
    const products = db.products
      .filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.category.toLowerCase().includes(q) ||
          p.storeName.toLowerCase().includes(q)
      )
      .slice(0, 6)
      .map((p) => ({
        _id: p._id,
        name: p.name,
        category: p.category,
        imageUrl: p.imageUrl,
        price: getEffectiveUnitPrice(p),
      }));
    const categories = snap.categories
      .filter((c) => c.name.toLowerCase().includes(q))
      .map((c) => c.name);
    const stores = snap.activeStores
      .filter((s) => s.name.toLowerCase().includes(q))
      .map((s) => ({ _id: s._id, name: s.name }));

    setPublicCache(res, 10);
    res.json({ products, categories, stores });
  });

  app.get('/api/products/:id/related', (req, res) => {
    const snap = getCatalogSnapshot();
    const db = getDb();
    const product = snap.productById.get(req.params.id);
    if (!product) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    const related = db.products
      .filter(
        (p) =>
          p._id !== product._id &&
          p.stock > 0 &&
          (p.category === product.category || p.storeId === product.storeId)
      )
      .slice(0, 4);
    setPublicCache(res, 15);
    res.json({ items: related });
  });

  app.get('/api/products/:id', (req, res) => {
    const snap = getCatalogSnapshot();
    const cachedDetail = productDetailJsonCache.get(req.params.id);
    if (cachedDetail && cachedDetail.revision === snap.revision) {
      sendCachedJson(req, res, cachedDetail.etag, cachedDetail.json, 25);
      return;
    }

    const db = getDb();
    const product = snap.productById.get(req.params.id);
    if (!product) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    const store = snap.storeById.get(product.storeId) || null;
    const reviews = db.reviews
      .filter((r) => r.productId === product._id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    const avgRating =
      reviews.length > 0
        ? Math.round((reviews.reduce((sum, r) => sum + r.rating, 0) / reviews.length) * 10) / 10
        : 0;
    const relatedProducts = db.products
      .filter((p) => p._id !== product._id && (p.category === product.category || p.storeId === product.storeId))
      .slice(0, 4);

    const etag = `W/"prd-${product._id}-${snap.revision}"`;
    const json = JSON.stringify({ product, store, reviews, avgRating, relatedProducts });
    productDetailJsonCache.set(product._id, { revision: snap.revision, etag, json });
    sendCachedJson(req, res, etag, json, 25);
  });

  // -------------------------------------------------------------------------
  // Cart, Wishlist & Coupons
  // -------------------------------------------------------------------------

  // Cart & Add-to-Cart routes are mounted via backend/proxy.ts above.

  // Wishlist endpoints
  app.get('/api/wishlist', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const ids = db.wishlists
      .filter((w) => w.userId === req.user!._id)
      .map((w) => w.productId);
    const products = db.products.filter((p) => ids.includes(p._id));
    res.json({ productIds: ids, products });
  });

  app.post('/api/wishlist/toggle', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const productId = String(req.body?.productId || '');
    if (!db.products.some((p) => p._id === productId)) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    const existingIdx = db.wishlists.findIndex(
      (w) => w.userId === req.user!._id && w.productId === productId
    );
    let saved = false;
    if (existingIdx >= 0) {
      db.wishlists.splice(existingIdx, 1);
      saved = false;
    } else {
      db.wishlists.push({
        userId: req.user!._id,
        productId,
        createdAt: new Date().toISOString(),
      });
      saved = true;
    }
    saveDb(db);
    const ids = db.wishlists
      .filter((w) => w.userId === req.user!._id)
      .map((w) => w.productId);
    res.json({ saved, productIds: ids });
  });

  // Notifications routes are mounted via backend/proxy.ts above.

  // Validate coupon code
  app.post('/api/coupons/validate', requireAuth, (req, res) => {
    const db = getDb();
    const code = String(req.body?.code || '').trim().toUpperCase();
    const subtotal = Number(req.body?.subtotal || 0);
    const coupon = db.coupons.find((c) => c.code.toUpperCase() === code) ?? null;
    const totals = calculateOrderTotals({
      items: [{ regularPrice: subtotal, unitPrice: subtotal, quantity: 1 }],
      coupon,
    });
    if (totals.couponError || !coupon) {
      res.status(400).json({ message: totals.couponError || 'Invalid coupon code.' });
      return;
    }
    res.json({
      coupon,
      discountAmount: totals.couponDiscount,
    });
  });

  // -------------------------------------------------------------------------
  // Orders, Cash on Delivery & Stripe Checkout
  // -------------------------------------------------------------------------

  // Helper: collect all Store Manager user IDs responsible for a given store
  const getStoreManagerRecipientIds = (
    db: ReturnType<typeof getDb>,
    storeId: string
  ): string[] => {
    const recipients = new Set<string>();
    const store = db.stores.find((s) => s._id === storeId);
    if (store?.managerId) recipients.add(store.managerId);
    for (const u of db.users) {
      if (u.role === 'manager' && (u.storeId === storeId || (store?.managerId && u._id === store.managerId))) {
        recipients.add(u._id);
      }
    }
    return Array.from(recipients);
  };

  // Helper: persist order notifications for both the seller(s) and the customer
  const notifyOrderPlaced = (db: ReturnType<typeof getDb>, orders: OrderRecord[]) => {
    for (const order of orders) {
      const itemsPreview = order.items
        .map((item) => `${item.quantity}x ${item.name}`)
        .join(', ');
      const shortPreview =
        itemsPreview.length > 70 ? `${itemsPreview.slice(0, 67)}...` : itemsPreview;

      const sellerIds = getStoreManagerRecipientIds(db, order.storeId);
      const sellerMsg = `New order #${order.orderNumber} from ${order.customerName} (${shortPreview}) · $${order.totalAmount.toFixed(2)} — Please confirm this order.`;
      for (const sellerId of sellerIds) {
        if (sellerId === order.customerId) continue;
        void addNotificationForUser(sellerId, {
          id: `order-seller-${order._id}-${sellerId}`,
          message: sellerMsg,
          variant: 'info',
        }).catch(() => {});
      }

      const buyerMsg = `Order #${order.orderNumber} placed with ${order.storeName} ($${order.totalAmount.toFixed(2)}). Waiting for seller confirmation.`;
      void addNotificationForUser(order.customerId, {
        id: `order-buyer-${order._id}`,
        message: buyerMsg,
        variant: 'success',
      }).catch(() => {});
    }
  };

  // Helper: resolve or auto-create a Store Manager's assigned store (resilient on cold starts)
  const ensureManagerStore = async (
    db: ReturnType<typeof getDb>,
    authUser: PublicUser,
    requestedStoreName?: string
  ): Promise<{ store: StoreRecord; updatedUser?: UserRecord; mutated: boolean }> => {
    const cleanRequested = String(requestedStoreName || '').trim();
    const fallbackName =
      cleanRequested ||
      (authUser.storeName && authUser.storeName.trim() !== 'Assigned Store'
        ? authUser.storeName.trim()
        : `${authUser.name || 'Partner'}'s Store`);

    let store =
      (authUser.storeId ? db.stores.find((s) => s._id === authUser.storeId) : undefined) ||
      db.stores.find((s) => s.managerId === authUser._id);
    let mutated = false;

    if (!store) {
      const baseSlug =
        fallbackName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '') || 'partner-store';
      const uniqueSlug = db.stores.some((s) => s.slug === baseSlug)
        ? `${baseSlug}-${Date.now().toString(36).slice(-4)}`
        : baseSlug;

      store = {
        _id: authUser.storeId || generateId('store'),
        name: fallbackName,
        slug: uniqueSlug,
        neighborhood: 'Local Partner Store',
        description: 'Fresh neighborhood grocery partner on GreenBasket.',
        deliveryEta: '35–50 min',
        rating: 4.8,
        managerId: authUser._id,
        isActive: true,
      };
      db.stores.push(store);
      mutated = true;
    } else {
      if (!store.managerId) {
        store.managerId = authUser._id;
        mutated = true;
      }
      if (cleanRequested.length >= 2 && cleanRequested !== store.name) {
        store.name = cleanRequested;
        for (const p of db.products) {
          if (p.storeId === store._id) p.storeName = cleanRequested;
        }
        mutated = true;
      }
    }

    let dbUser = db.users.find((u) => u._id === authUser._id);
    if (!dbUser) {
      dbUser = (await findUserByIdFromMongo(authUser._id)) ?? undefined;
    }
    let updatedUser: UserRecord | undefined;
    if (dbUser && (dbUser.storeId !== store._id || dbUser.storeName !== store.name)) {
      dbUser.storeId = store._id;
      dbUser.storeName = store.name;
      updatedUser = dbUser;
      mutated = true;
    }

    if (mutated) {
      await saveDbAndSync(db, { store, user: updatedUser });
    }

    return { store, updatedUser, mutated };
  };

  // Atomically updates payment status, stock, coupon usage, and cart (safe to call twice).
  const finalizeTransactionGroup = (
    db: ReturnType<typeof getDb>,
    primaryTranId: string,
    mode: 'success' | 'fail' | 'cancel',
    verifiedGatewaySessionId?: string
  ): { primaryTxn: TransactionRecord | null; primaryOrder: OrderRecord | null; groupTxns: TransactionRecord[] } => {
    const primaryTxn = db.transactions.find((t) => t.transactionId === primaryTranId) || null;
    if (!primaryTxn) {
      return { primaryTxn: null, primaryOrder: null, groupTxns: [] };
    }
    const baseGroupId = primaryTxn.gatewaySessionId;
    const groupTxns = baseGroupId
      ? db.transactions.filter((t) => t.gatewaySessionId === baseGroupId)
      : [primaryTxn];
    const nowIso = new Date().toISOString();
    const newlyPaidOrders: OrderRecord[] = [];

    for (const txn of groupTxns) {
      const order = db.orders.find((o) => o._id === txn.orderId);
      const wasAlreadyPaid = txn.paymentStatus === 'Paid';

      if (mode === 'success') {
        if (!wasAlreadyPaid) {
          txn.paymentStatus = 'Paid';
          txn.paidAt = nowIso;
          if (verifiedGatewaySessionId) txn.gatewaySessionId = verifiedGatewaySessionId;
          if (order) {
            order.paymentStatus = 'Paid';
            order.paidAt = nowIso;
            if (verifiedGatewaySessionId) order.gatewaySessionId = verifiedGatewaySessionId;
            if (order.orderStatus === 'Pending' || order.orderStatus === 'Cancelled') {
              order.orderStatus = 'Confirmed';
            }
            order.updatedAt = nowIso;
            newlyPaidOrders.push(order);
            for (const item of order.items) {
              const prod = db.products.find((p) => p._id === item.productId);
              if (prod) {
                prod.stock = Math.max(0, prod.stock - item.quantity);
              }
            }
            if (order.couponCode && order.discountAmount > 0) {
              const coupon = db.coupons.find(
                (c) => c.code.toUpperCase() === order.couponCode?.toUpperCase()
              );
              if (coupon) coupon.usedCount += 1;
            }
          }
        }
        const shouldClearCart = !groupTxns.some((gt) => {
          const ord = db.orders.find((o) => o._id === gt.orderId);
          return ord?.checkoutSource === 'buynow';
        });
        if (shouldClearCart) {
          db.carts[txn.customerId] = [];
        }
      } else if (mode === 'fail') {
        if (!wasAlreadyPaid) {
          txn.paymentStatus = 'Failed';
          if (order) {
            order.paymentStatus = 'Failed';
            order.orderStatus = 'Cancelled';
            order.updatedAt = nowIso;
          }
        }
      } else if (mode === 'cancel') {
        if (!wasAlreadyPaid) {
          txn.paymentStatus = 'Cancelled';
          if (order) {
            order.paymentStatus = 'Cancelled';
            order.orderStatus = 'Cancelled';
            order.updatedAt = nowIso;
          }
        }
      }
    }

    saveDb(db);
    if (newlyPaidOrders.length > 0) {
      notifyOrderPlaced(db, newlyPaidOrders);
    }
    const primaryOrder = db.orders.find((o) => o._id === primaryTxn.orderId) || null;
    return { primaryTxn, primaryOrder, groupTxns };
  };

  // Place Order & Initiate Payment (strictly server-calculated totals)
  app.post('/api/orders', requireAuth, async (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const { items, deliveryInfo, paymentMethod, couponCode, source } = req.body ?? {};
    const checkoutSource: 'cart' | 'buynow' = source === 'buynow' ? 'buynow' : 'cart';

    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ message: 'Your cart is empty.' });
      return;
    }
    const customerName = String(deliveryInfo?.customerName || '').trim();
    const contactNumber = String(deliveryInfo?.contactNumber || '').trim();
    const deliveryAddress = String(deliveryInfo?.deliveryAddress || '').trim();
    if (!customerName || !contactNumber || !deliveryAddress) {
      res.status(400).json({ message: 'Please complete Name, Contact Number, and Delivery Address.' });
      return;
    }

    const method: PaymentMethod = paymentMethod === 'Stripe' ? 'Stripe' : 'COD';

    // Check gateway secrets upfront before persisting any order
    if (method === 'Stripe' && !isStripeConfigured()) {
      res.status(503).json({
        message:
          'Stripe checkout is not configured on the server yet (missing STRIPE_SECRET_KEY). Please choose Cash on Delivery or configure Stripe secrets.',
      });
      return;
    }

    const validatedItems: Array<{
      product: ProductRecord;
      quantity: number;
      unitPrice: number;
      regularPrice: number;
    }> = [];

    for (const reqItem of items) {
      const product = db.products.find((p) => p._id === reqItem?.productId);
      if (!product) {
        res.status(404).json({ message: 'One or more products are no longer available.' });
        return;
      }
      const qty = Math.floor(Number(reqItem?.quantity) || 0);
      if (qty <= 0 || qty > product.stock) {
        res.status(400).json({
          message: `Insufficient stock for ${product.name}. Available: ${product.stock}.`,
        });
        return;
      }
      validatedItems.push({
        product,
        quantity: qty,
        unitPrice: getEffectiveUnitPrice(product),
        regularPrice: product.regularPrice,
      });
    }

    const combinedSubtotal = validatedItems.reduce((sum, vi) => sum + vi.unitPrice * vi.quantity, 0);
    const cleanCouponCode = typeof couponCode === 'string' ? couponCode.trim().toUpperCase() : '';
    let coupon = null;
    if (cleanCouponCode) {
      const found = db.coupons.find((c) => c.code.toUpperCase() === cleanCouponCode);
      if (!found || !found.isActive) {
        res.status(400).json({ message: `Coupon "${cleanCouponCode}" is invalid or inactive.` });
        return;
      }
      if (new Date(found.expiresAt).getTime() < Date.now()) {
        res.status(400).json({ message: `Coupon "${cleanCouponCode}" has expired.` });
        return;
      }
      if (found.usedCount >= found.maxUses) {
        res.status(400).json({ message: `Coupon "${cleanCouponCode}" has reached its usage limit.` });
        return;
      }
      if (combinedSubtotal < found.minOrderAmount) {
        res.status(400).json({
          message: `Coupon "${cleanCouponCode}" requires a minimum order of $${found.minOrderAmount.toFixed(2)}.`,
        });
        return;
      }
      coupon = found;
    }

    const byStore = new Map<string, typeof validatedItems>();
    for (const vi of validatedItems) {
      const arr = byStore.get(vi.product.storeId) ?? [];
      arr.push(vi);
      byStore.set(vi.product.storeId, arr);
    }

    const nowIso = new Date().toISOString();
    const txnPrefix = method === 'COD' ? 'COD' : 'STR';
    const primaryTranId = `${txnPrefix}-${Date.now().toString(36).toUpperCase()}-${Math.floor(
      100 + Math.random() * 900
    )}`;
    const groupKey = `grp_${primaryTranId}`;

    const createdOrders: OrderRecord[] = [];
    const createdTransactions: TransactionRecord[] = [];
    let grandTotal = 0;

    let storeIndex = 0;
    for (const [storeId, storeItems] of byStore.entries()) {
      const totals = calculateOrderTotals({
        items: storeItems.map((si) => ({
          regularPrice: si.regularPrice,
          unitPrice: si.unitPrice,
          quantity: si.quantity,
        })),
        coupon: storeIndex === 0 ? coupon : null,
      });
      grandTotal += totals.finalPayable;

      const orderNumber = `GB-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
      const transactionId =
        storeIndex === 0 ? primaryTranId : `${primaryTranId}-${storeIndex + 1}`;

      const order: OrderRecord = {
        _id: generateId('ord'),
        orderNumber,
        customerId: req.user!._id,
        customerName: req.user!.name,
        customerEmail: req.user!.email,
        storeId,
        storeName: storeItems[0].product.storeName,
        items: storeItems.map((si) => ({
          productId: si.product._id,
          name: si.product.name,
          imageUrl: si.product.imageUrl,
          unit: si.product.unit,
          unitPrice: si.unitPrice,
          quantity: si.quantity,
          lineTotal: Math.round(si.unitPrice * si.quantity * 100) / 100,
        })),
        subtotal: totals.subtotal,
        discountAmount: totals.couponDiscount,
        couponCode: totals.couponDiscount > 0 && coupon ? coupon.code : undefined,
        deliveryCharge: totals.deliveryCharge,
        totalAmount: totals.finalPayable,
        paymentMethod: method,
        paymentStatus: 'Unpaid',
        orderStatus: 'Pending',
        transactionId,
        gatewaySessionId: groupKey,
        checkoutSource,
        deliveryInfo: {
          customerName,
          contactNumber,
          deliveryAddress,
          notes: typeof deliveryInfo?.notes === 'string' ? deliveryInfo.notes.trim() : undefined,
        },
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      const txn: TransactionRecord = {
        _id: generateId('txn'),
        transactionId,
        orderId: order._id,
        orderNumber: order.orderNumber,
        customerId: req.user!._id,
        customerName: req.user!.name,
        storeId: order.storeId,
        storeName: order.storeName,
        amount: order.totalAmount,
        paymentMethod: method,
        paymentStatus: 'Unpaid',
        gatewaySessionId: groupKey,
        createdAt: nowIso,
      };

      createdOrders.push(order);
      createdTransactions.push(txn);
      storeIndex += 1;
    }

    const roundedGrandTotal = Math.round(grandTotal * 100) / 100;
    const primaryOrder = createdOrders[0];
    const lineSummary = validatedItems
      .map((vi) => `${vi.quantity}x ${vi.product.name}`)
      .join(', ');
    const { serverUrl } = getCallbackBaseUrls(req);

    // Cash on Delivery: commit immediately, deduct stock, clear cart
    if (method === 'COD') {
      for (const order of createdOrders) {
        db.orders.unshift(order);
      }
      for (const txn of createdTransactions) {
        db.transactions.unshift(txn);
      }
      for (const vi of validatedItems) {
        vi.product.stock = Math.max(0, vi.product.stock - vi.quantity);
      }
      if (coupon && createdOrders.some((o) => o.discountAmount > 0)) {
        coupon.usedCount += 1;
      }
      if (checkoutSource !== 'buynow') {
        db.carts[req.user!._id] = [];
      }
      saveDb(db);
      notifyOrderPlaced(db, createdOrders);

      res.status(201).json({
        orders: createdOrders,
        transactions: createdTransactions,
        serverTotals: { finalPayable: roundedGrandTotal },
        redirectPath: `/payment/success?tran_id=${encodeURIComponent(
          primaryOrder.transactionId
        )}&order=${encodeURIComponent(primaryOrder.orderNumber)}&method=COD`,
      });
      return;
    }

    // Online Payment: initiate real Stripe Checkout session first
    try {
      const stripeSession = await createStripeCheckoutSession({
        transactionId: primaryTranId,
        orderNumber: primaryOrder.orderNumber,
        customerEmail: req.user!.email,
        totalAmount: roundedGrandTotal,
        lineSummary,
        serverUrl,
      });
      const gatewayUrl = stripeSession.checkoutUrl;
      const gatewaySessionId = stripeSession.sessionId;

      for (const order of createdOrders) {
        order.gatewaySessionId = gatewaySessionId;
        db.orders.unshift(order);
      }
      for (const txn of createdTransactions) {
        txn.gatewaySessionId = gatewaySessionId;
        db.transactions.unshift(txn);
      }
      saveDb(db);

      res.status(201).json({
        orders: createdOrders,
        transactions: createdTransactions,
        serverTotals: { finalPayable: roundedGrandTotal },
        gatewayUrl,
      });
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode || 502;
      res.status(status).json({
        message:
          (err as Error).message ||
          `Unable to initiate ${method} payment session. Please try again or use Cash on Delivery.`,
      });
    }
  });

  // Stripe Success Callback (verifies Checkout Session directly with Stripe API)
  app.get('/api/payments/stripe/success', async (req, res) => {
    const { clientUrl } = getCallbackBaseUrls(req);
    const sessionId = String(req.query.session_id || '').trim();
    const tranId = String(req.query.tran_id || '').trim();
    const orderNum = String(req.query.order || '').trim();

    if (!sessionId || !tranId) {
      res.redirect(303, `${clientUrl}/payment/fail?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(orderNum)}&reason=missing_session`);
      return;
    }

    try {
      const verified = await verifyStripeCheckoutSession(sessionId);
      const db = getDb();
      if (verified.paid && (!verified.transactionId || verified.transactionId === tranId)) {
        finalizeTransactionGroup(db, tranId, 'success', sessionId);
        res.redirect(303, `${clientUrl}/payment/success?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(orderNum)}`);
        return;
      }
      finalizeTransactionGroup(db, tranId, 'fail');
      res.redirect(303, `${clientUrl}/payment/fail?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(orderNum)}&reason=unpaid`);
    } catch {
      res.redirect(303, `${clientUrl}/payment/fail?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(orderNum)}&reason=verification_error`);
    }
  });

  // Payment Fail Callbacks
  const handlePaymentFail = (req: express.Request, res: express.Response) => {
    const { clientUrl } = getCallbackBaseUrls(req);
    const tranId = String(req.body?.tran_id || req.query.tran_id || '').trim();
    const orderNum = String(req.query.order || '').trim();
    const db = getDb();
    const result = tranId ? finalizeTransactionGroup(db, tranId, 'fail') : { primaryOrder: null };
    const resolvedOrder = orderNum || result.primaryOrder?.orderNumber || '';
    res.redirect(303, `${clientUrl}/payment/fail?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(resolvedOrder)}`);
  };
  app.post('/api/payments/fail', handlePaymentFail);
  app.get('/api/payments/fail', handlePaymentFail);
  app.post('/fail', handlePaymentFail);

  // Payment Cancel Callbacks
  const handlePaymentCancel = (req: express.Request, res: express.Response) => {
    const { clientUrl } = getCallbackBaseUrls(req);
    const tranId = String(req.body?.tran_id || req.query.tran_id || '').trim();
    const orderNum = String(req.query.order || '').trim();
    const db = getDb();
    const result = tranId ? finalizeTransactionGroup(db, tranId, 'cancel') : { primaryOrder: null };
    const resolvedOrder = orderNum || result.primaryOrder?.orderNumber || '';
    res.redirect(303, `${clientUrl}/payment/cancel?tran_id=${encodeURIComponent(tranId)}&order=${encodeURIComponent(resolvedOrder)}`);
  };
  app.post('/api/payments/cancel', handlePaymentCancel);
  app.get('/api/payments/cancel', handlePaymentCancel);
  app.post('/cancel', handlePaymentCancel);

  // Read-only payment status lookup for result pages (never allows client to forge Paid)
  app.post('/api/payments/callback', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const { transactionId } = req.body ?? {};
    const txn = db.transactions.find(
      (t) =>
        t.transactionId === transactionId &&
        (t.customerId === req.user!._id || req.user!.role === 'admin')
    );
    if (!txn) {
      res.status(404).json({ message: 'Transaction not found.' });
      return;
    }
    const order = db.orders.find((o) => o._id === txn.orderId) || null;
    res.json({ transaction: txn, order });
  });

  // -------------------------------------------------------------------------
  // Customer Dashboard & Orders
  // -------------------------------------------------------------------------

  app.get('/api/customer/dashboard', requireAuth, async (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const mongoOverview = await aggregateCustomerOverviewMongo(req.user!._id).catch(() => null);
    const overview =
      mongoOverview ??
      aggregateCustomerOverview({
        customerId: req.user!._id,
        orders: db.orders,
      });
    const orders = db.orders
      .filter((o) => o.customerId === req.user!._id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json({ overview, orders, recentOrders: orders.slice(0, 5) });
  });

  app.patch('/api/customer/orders/:id/cancel', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const order = db.orders.find((o) => o._id === req.params.id && o.customerId === req.user!._id);
    if (!order) {
      res.status(404).json({ message: 'Order not found.' });
      return;
    }
    if (order.orderStatus === 'Delivered' || order.orderStatus === 'Out for Delivery') {
      res.status(400).json({ message: 'Orders already out for delivery or delivered cannot be cancelled.' });
      return;
    }
    order.orderStatus = 'Cancelled';
    order.updatedAt = new Date().toISOString();
    for (const item of order.items) {
      const prod = db.products.find((p) => p._id === item.productId);
      if (prod) prod.stock += item.quantity;
    }
    saveDb(db);
    for (const sellerId of getStoreManagerRecipientIds(db, order.storeId)) {
      if (sellerId === order.customerId) continue;
      void addNotificationForUser(sellerId, {
        id: `order-cancel-${order._id}-${sellerId}`,
        message: `Order #${order.orderNumber} was cancelled by ${order.customerName}.`,
        variant: 'info',
      }).catch(() => {});
    }
    res.json({ order });
  });

  // Product Reviews
  app.post('/api/products/:id/reviews', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const product = db.products.find((p) => p._id === req.params.id);
    if (!product) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    const hasPurchased = db.orders.some(
      (o) =>
        o.customerId === req.user!._id &&
        o.orderStatus !== 'Cancelled' &&
        o.items.some((i) => i.productId === product._id)
    );
    if (!hasPurchased) {
      res.status(403).json({ message: 'Only verified buyers of this item can post a review.' });
      return;
    }
    const rating = Math.max(1, Math.min(5, Math.round(Number(req.body?.rating) || 5)));
    const comment = String(req.body?.comment || '').trim();
    if (!comment) {
      res.status(400).json({ message: 'Please write a short review comment.' });
      return;
    }
    const review = {
      _id: generateId('rev'),
      productId: product._id,
      userId: req.user!._id,
      userName: req.user!.name,
      userPhoto: req.user!.photoUrl,
      rating,
      comment,
      createdAt: new Date().toISOString(),
    };
    db.reviews.unshift(review);
    saveDb(db);
    res.status(201).json({ review });
  });

  // -------------------------------------------------------------------------
  // Store Manager Dashboard & Store-Scoped Product CRUD
  // -------------------------------------------------------------------------

  app.get(
    '/api/manager/dashboard',
    requireAuth,
    requireRole('manager'),
    async (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const { store } = await ensureManagerStore(db, req.user!);
      const storeId = store._id;
      const mongoOverview = await aggregateManagerOverviewMongo(storeId).catch(() => null);
      const overview =
        mongoOverview ??
        aggregateManagerOverview({
          storeId,
          products: db.products,
          orders: db.orders,
        });
      const products = db.products.filter((p) => p.storeId === storeId);
      const orders = db.orders
        .filter((o) => o.storeId === storeId)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      const salesChart = aggregateSalesTrend(db.orders, storeId);
      const categoryChart = aggregateCategoryBreakdown(products);
      res.json({ overview, products, orders, salesChart, categoryChart, store });
    }
  );

  app.post(
    '/api/manager/products',
    requireAuth,
    requireRole('manager'),
    async (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const { name, storeName, category, description, unit, regularPrice, discountedPrice, stock, imageUrl } =
        req.body ?? {};
      const cleanName = String(name || '').trim();
      const cleanStoreName = typeof storeName === 'string' ? storeName.trim() : '';
      const cleanCat = String(category || '').trim();
      const cleanDesc = String(description || '').trim();
      const cleanUnit = String(unit || '').trim();
      const price = Number(regularPrice);
      const disc =
        discountedPrice !== '' && discountedPrice !== null && discountedPrice !== undefined
          ? Number(discountedPrice)
          : null;
      const stockNum = Math.max(0, Math.floor(Number(stock) || 0));
      const cleanImg = String(imageUrl || '/src/assets/images/product_organic_produce_1797496521435.jpg').trim();

      if (!cleanName || !cleanCat || !cleanDesc || !cleanUnit || Number.isNaN(price) || price <= 0) {
        res.status(400).json({ message: 'Please provide valid product name, category, description, unit, and price.' });
        return;
      }
      if (disc !== null && (Number.isNaN(disc) || disc <= 0 || disc >= price)) {
        res.status(400).json({ message: 'Discounted price must be lower than the regular price.' });
        return;
      }
      if (!isSafeHttpUrl(cleanImg)) {
        res.status(400).json({ message: 'Image URL must be a relative path or http(s) URL.' });
        return;
      }

      const { store, updatedUser } = await ensureManagerStore(db, req.user!, cleanStoreName || undefined);

      const product: ProductRecord = {
        _id: generateId('prod'),
        name: cleanName,
        category: cleanCat,
        description: cleanDesc,
        unit: cleanUnit,
        regularPrice: Math.round(price * 100) / 100,
        discountedPrice: disc !== null ? Math.round(disc * 100) / 100 : null,
        stock: stockNum,
        storeId: store._id,
        storeName: store.name,
        imageUrl: cleanImg,
        isFeatured: true,
        createdAt: new Date().toISOString(),
      };
      db.products.unshift(product);
      saveDb(db);

      let publicUser: PublicUser | undefined;
      let refreshedToken: string | undefined;
      if (updatedUser || req.user!.storeId !== store._id || req.user!.storeName !== store.name) {
        publicUser = updatedUser
          ? toPublicUser(updatedUser)
          : { ...req.user!, storeId: store._id, storeName: store.name };
        refreshedToken = signAuthToken(publicUser);
        setSessionCookie(res, refreshedToken, req);
      }

      res.status(201).json({ product, store, user: publicUser, token: refreshedToken });
    }
  );

  app.patch(
    '/api/manager/products/:id',
    requireAuth,
    requireRole('manager'),
    async (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const { store } = await ensureManagerStore(db, req.user!);
      const product = db.products.find(
        (p) => p._id === req.params.id && p.storeId === store._id
      );
      if (!product) {
        res.status(404).json({ message: 'Product not found in your assigned store.' });
        return;
      }
      const { name, category, description, unit, regularPrice, discountedPrice, stock, imageUrl } =
        req.body ?? {};
      if (typeof name === 'string' && name.trim()) product.name = name.trim();
      if (typeof category === 'string' && category.trim()) product.category = category.trim();
      if (typeof description === 'string' && description.trim()) product.description = description.trim();
      if (typeof unit === 'string' && unit.trim()) product.unit = unit.trim();
      if (regularPrice !== undefined && Number(regularPrice) > 0) {
        product.regularPrice = Math.round(Number(regularPrice) * 100) / 100;
      }
      if (discountedPrice === null || discountedPrice === '') {
        product.discountedPrice = null;
      } else if (discountedPrice !== undefined && Number(discountedPrice) > 0) {
        const d = Math.round(Number(discountedPrice) * 100) / 100;
        product.discountedPrice = d < product.regularPrice ? d : null;
      }
      if (stock !== undefined && !Number.isNaN(Number(stock))) {
        product.stock = Math.max(0, Math.floor(Number(stock)));
      }
      if (typeof imageUrl === 'string' && imageUrl.trim() && isSafeHttpUrl(imageUrl.trim())) {
        product.imageUrl = imageUrl.trim();
      }
      saveDb(db);
      res.json({ product });
    }
  );

  app.delete(
    '/api/manager/products/:id',
    requireAuth,
    requireRole('manager'),
    async (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const { store } = await ensureManagerStore(db, req.user!);
      const idx = db.products.findIndex(
        (p) => p._id === req.params.id && p.storeId === store._id
      );
      if (idx < 0) {
        res.status(404).json({ message: 'Product not found in your assigned store.' });
        return;
      }
      db.products.splice(idx, 1);
      saveDb(db);
      res.json({ ok: true });
    }
  );

  app.patch(
    '/api/manager/orders/:id/status',
    requireAuth,
    requireRole('manager'),
    async (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const { store } = await ensureManagerStore(db, req.user!);
      const order = db.orders.find(
        (o) => o._id === req.params.id && o.storeId === store._id
      );
      if (!order) {
        res.status(404).json({ message: 'Order not found for your store.' });
        return;
      }
      const allowed: OrderStatus[] = [
        'Pending',
        'Confirmed',
        'Processing',
        'Ready for Delivery',
        'Out for Delivery',
        'Delivered',
        'Cancelled',
      ];
      const nextStatus = req.body?.orderStatus as OrderStatus;
      if (!allowed.includes(nextStatus)) {
        res.status(400).json({ message: 'Invalid order status.' });
        return;
      }
      const previousStatus = order.orderStatus;
      order.orderStatus = nextStatus;
      const nowIso = new Date().toISOString();
      if (nextStatus === 'Delivered' && order.paymentMethod === 'COD') {
        order.paymentStatus = 'Paid';
        order.paidAt = order.paidAt || nowIso;
        const txn = db.transactions.find((t) => t.orderId === order._id);
        if (txn) {
          txn.paymentStatus = 'Paid';
          txn.paidAt = txn.paidAt || nowIso;
        }
      }
      order.updatedAt = nowIso;
      saveDb(db);

      if (previousStatus !== nextStatus) {
        let customerMessage = `Order #${order.orderNumber} from ${order.storeName} is now ${nextStatus}.`;
        let variant: 'success' | 'info' | 'error' = 'info';

        switch (nextStatus) {
          case 'Confirmed':
            customerMessage = `Your order #${order.orderNumber} has been confirmed by ${order.storeName}! It is now being prepared.`;
            variant = 'success';
            break;
          case 'Processing':
            customerMessage = `${order.storeName} is packing your order #${order.orderNumber}.`;
            variant = 'info';
            break;
          case 'Ready for Delivery':
            customerMessage = `Your order #${order.orderNumber} from ${order.storeName} is packed and ready for delivery.`;
            variant = 'info';
            break;
          case 'Out for Delivery':
            customerMessage = `Your order #${order.orderNumber} from ${order.storeName} is out for delivery! Get ready to receive it.`;
            variant = 'info';
            break;
          case 'Delivered':
            customerMessage = `Delivery confirmed! Your order #${order.orderNumber} from ${order.storeName} has been delivered. Enjoy your groceries!`;
            variant = 'success';
            break;
          case 'Cancelled':
            customerMessage = `Your order #${order.orderNumber} was cancelled by ${order.storeName}.`;
            variant = 'error';
            break;
          default:
            break;
        }

        void addNotificationForUser(order.customerId, {
          id: `order-status-${order._id}-${nextStatus.toLowerCase().replace(/\s+/g, '-')}-${Date.now()}`,
          message: customerMessage,
          variant,
        }).catch(() => {});
      }

      res.json({ order });
    }
  );

  // -------------------------------------------------------------------------
  // Admin Dashboard & Platform Controls
  // -------------------------------------------------------------------------

  app.get('/api/admin/dashboard', requireAuth, requireRole('admin'), async (req, res) => {
    const db = getDb();
    const mongoOverview = await aggregateAdminOverviewMongo().catch(() => null);
    const overview =
      mongoOverview ??
      aggregateAdminOverview({
        users: db.users,
        stores: db.stores,
        products: db.products,
        orders: db.orders,
        transactions: db.transactions,
      });
    const managers = db.users.filter((u) => u.role === 'manager').map(toPublicUser);
    const statusFilter = typeof req.query.paymentStatus === 'string' ? req.query.paymentStatus : 'All';
    const transactions =
      statusFilter && statusFilter !== 'All'
        ? db.transactions.filter((t) => t.paymentStatus === statusFilter)
        : db.transactions;
    const salesChart = aggregateSalesTrend(db.orders);
    const categoryChart = aggregateCategoryBreakdown(db.products);
    const coupons = db.coupons;
    res.json({
      overview,
      managers,
      transactions: transactions.sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      salesChart,
      categoryChart,
      coupons,
      stores: db.stores,
    });
  });

  app.patch(
    '/api/admin/managers/:id/toggle',
    requireAuth,
    requireRole('admin'),
    async (req, res) => {
      const db = getDb();
      const manager = db.users.find((u) => u._id === req.params.id && u.role === 'manager');
      if (!manager) {
        res.status(404).json({ message: 'Store Manager not found.' });
        return;
      }
      manager.isActive = !manager.isActive;
      await saveDbAndSync(db, { user: manager });
      res.json({ manager: toPublicUser(manager) });
    }
  );

  app.post('/api/admin/coupons', requireAuth, requireRole('admin'), (req, res) => {
    const db = getDb();
    const code = String(req.body?.code || '').trim().toUpperCase();
    const discountPercent = Math.min(80, Math.max(1, Number(req.body?.discountPercent) || 10));
    const minOrderAmount = Math.max(0, Number(req.body?.minOrderAmount) || 0);
    const maxUses = Math.max(1, Math.floor(Number(req.body?.maxUses) || 100));
    const expiresAt = req.body?.expiresAt
      ? new Date(req.body.expiresAt).toISOString()
      : new Date(Date.now() + 90 * 86400 * 1000).toISOString();

    if (!code || code.length < 3) {
      res.status(400).json({ message: 'Coupon code must be at least 3 characters.' });
      return;
    }
    if (db.coupons.some((c) => c.code.toUpperCase() === code)) {
      res.status(409).json({ message: 'A coupon with this code already exists.' });
      return;
    }
    const coupon = {
      _id: generateId('coup'),
      code,
      discountPercent,
      minOrderAmount,
      maxUses,
      usedCount: 0,
      expiresAt,
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    db.coupons.unshift(coupon);
    saveDb(db);
    res.status(201).json({ coupon });
  });

  // -------------------------------------------------------------------------
  // Groq / Grok (xAI) AI Grocery Assistant
  // -------------------------------------------------------------------------

  const parseAssistantPayload = (req: AuthenticatedRequest) => {
    const db = getDb();
    const message = String(req.body?.message || '').trim().slice(0, 800);
    const history = Array.isArray(req.body?.history)
      ? req.body.history
          .filter(
            (h: unknown): h is { role: 'user' | 'assistant'; text: string } =>
              Boolean(h) &&
              typeof h === 'object' &&
              ((h as { role?: unknown }).role === 'user' || (h as { role?: unknown }).role === 'assistant') &&
              typeof (h as { text?: unknown }).text === 'string'
          )
          .slice(-6)
      : [];
    const rawCartItems = Array.isArray(req.body?.cartItems) ? req.body.cartItems : [];
    const cartItems: Array<{
      name: string;
      quantity: number;
      unitPrice: number;
      storeName: string;
    }> = [];
    for (const item of rawCartItems.slice(0, 20)) {
      const prod = db.products.find((p) => p._id === String(item?.productId || ''));
      if (!prod) continue;
      const qty = Math.max(1, Math.min(99, Math.floor(Number(item?.quantity) || 1)));
      cartItems.push({
        name: prod.name,
        quantity: qty,
        unitPrice: getEffectiveUnitPrice(prod),
        storeName: prod.storeName,
      });
    }
    let userContext:
      | {
          name: string;
          email: string;
          role: string;
          wishlistCount: number;
          totalOrders: number;
          recentOrders: Array<{
            orderNumber: string;
            storeName: string;
            orderStatus: string;
            paymentStatus: string;
            totalAmount: number;
            itemCount: number;
          }>;
          storeName?: string;
          storeStats?: {
            totalProducts: number;
            lowStockCount: number;
            outOfStockCount: number;
            pendingOrders: number;
            totalSales: number;
          };
          platformSummary?: {
            totalUsers: number;
            totalStores: number;
            totalProducts: number;
            totalOrders: number;
            pendingOrders: number;
            totalRevenue: number;
          };
        }
      | undefined;

    if (req.user) {
      const myOrders = db.orders
        .filter((o) => o.customerId === req.user!._id)
        .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      const wishlistCount = db.wishlists.filter((w) => w.userId === req.user!._id).length;

      userContext = {
        name: req.user.name,
        email: req.user.email,
        role: req.user.role,
        wishlistCount,
        totalOrders: myOrders.length,
        recentOrders: myOrders.slice(0, 4).map((o) => ({
          orderNumber: o.orderNumber,
          storeName: o.storeName,
          orderStatus: o.orderStatus,
          paymentStatus: o.paymentStatus,
          totalAmount: o.totalAmount,
          itemCount: o.items.reduce((sum, item) => sum + item.quantity, 0),
        })),
      };

      if (req.user.role === 'manager' && req.user.storeId) {
        const stats = aggregateManagerOverview({
          storeId: req.user.storeId,
          products: db.products,
          orders: db.orders,
        });
        userContext.storeName =
          req.user.storeName || db.stores.find((s) => s._id === req.user!.storeId)?.name || 'My Store';
        userContext.storeStats = {
          totalProducts: stats.totalProducts,
          lowStockCount: stats.lowStockProducts,
          outOfStockCount: stats.outOfStockProducts,
          pendingOrders: stats.pendingOrders,
          totalSales: stats.totalSales,
        };
      }

      if (req.user.role === 'admin') {
        const overview = aggregateAdminOverview({
          users: db.users,
          stores: db.stores,
          products: db.products,
          orders: db.orders,
          transactions: db.transactions,
        });
        userContext.platformSummary = {
          totalUsers: db.users.length,
          totalStores: overview.totalStores,
          totalProducts: overview.totalProducts,
          totalOrders: overview.totalOrders,
          pendingOrders: overview.pendingOrders,
          totalRevenue: overview.totalRevenue,
        };
      }
    }

    return { db, message, history, cartItems, userContext };
  };

  app.get(['/api/ai/assistant', '/api/ai/assistant/stream'], (req, res) => {
    res.json({
      ok: true,
      endpoint: req.path,
      method: 'POST',
      aiConfigured: isAiAssistantConfigured(),
      aiProviders: getAiProviderConfigs().map((p) => p.provider),
      message:
        'GreenBasket AI Assistant is online. Send a POST request with JSON { "message": "..." } or use the chat button on GreenBasket.',
    });
  });

  app.post('/api/ai/assistant', attachOptionalUser, aiRateLimiter, async (req: AuthenticatedRequest, res) => {
    try {
      const { db, message, history, cartItems, userContext } = parseAssistantPayload(req);
      if (!message) {
        res.status(400).json({ message: 'Please enter a grocery question.' });
        return;
      }

      const result = await runGroceryAssistant({
        message,
        history,
        products: db.products,
        stores: db.stores,
        coupons: db.coupons,
        reviews: db.reviews,
        cartItems,
        userContext,
      });
      const suggestedProducts = db.products.filter((p) =>
        result.suggestedProductIds.slice(0, 3).includes(p._id)
      );
      res.json({
        reply: result.reply,
        suggestedProducts,
        followUpPrompts: result.followUpPrompts,
        appliedTip: result.appliedTip,
      });
    } catch (error) {
      const err = error as Error & { statusCode?: number; status?: number };
      const status = err.statusCode || err.status || 500;
      const msg =
        status === 429
          ? 'AI assistant rate limit reached. Please wait a moment and try again.'
          : err.message || 'Unable to reach AI Grocery Assistant right now.';
      res.status(status).json({ message: msg });
    }
  });

  app.post('/api/ai/assistant/stream', attachOptionalUser, aiRateLimiter, async (req: AuthenticatedRequest, res) => {
    const { db, message, history, cartItems, userContext } = parseAssistantPayload(req);
    if (!message) {
      res.status(400).json({ message: 'Please enter a grocery question.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write(':ok\n\n');

    const writeEvent = (event: string, data: Record<string, unknown>) => {
      if (res.writableEnded || res.destroyed) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify({ type: event, ...data })}\n\n`);
    };

    const controller = new AbortController();
    let closedByClient = false;
    res.on('close', () => {
      if (res.destroyed && !res.writableEnded) {
        closedByClient = true;
        controller.abort();
      }
    });

    try {
      const result = await streamGroceryAssistant({
        message,
        history,
        products: db.products,
        stores: db.stores,
        coupons: db.coupons,
        reviews: db.reviews,
        cartItems,
        userContext,
        signal: controller.signal,
        onTextDelta: (chunk) => {
          writeEvent('delta', { text: chunk });
        },
      });

      if (!closedByClient) {
        const suggestedProducts = db.products.filter((p) =>
          result.suggestedProductIds.slice(0, 3).includes(p._id)
        );
        writeEvent('meta', {
          suggestedProducts,
          followUpPrompts: result.followUpPrompts,
          appliedTip: result.appliedTip,
        });
        writeEvent('done', { ok: true });
      }
    } catch (error) {
      if (!closedByClient) {
        const err = error as Error & { statusCode?: number; status?: number };
        const status = err.statusCode || err.status || 500;
        const msg =
          status === 429
            ? 'AI assistant rate limit reached. Please wait a moment and try again.'
            : err.message || 'Unable to reach AI Grocery Assistant right now.';
        writeEvent('error', { message: msg, status });
      }
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  // Pre-warm AI TLS socket & common starter chips quietly after boot so first click feels instant.
  if (!process.env.VERCEL) {
    setTimeout(() => {
      const db = getDb();
      prewarmAssistantCache({
        products: db.products,
        stores: db.stores,
        coupons: db.coupons,
        reviews: db.reviews,
      });
    }, 1200).unref();
  }

  // Clean JSON 404 for unknown API routes (instead of falling through to SPA HTML)
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ message: 'API endpoint not found.' });
  });

  // Global Express JSON error handler (CORS rejections, malformed JSON, unexpected errors)
  app.use((err: Error & { status?: number; statusCode?: number; type?: string }, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    if (err.message === 'Origin not allowed by CORS policy') {
      res.status(403).json({ message: 'Origin not allowed by CORS policy.' });
      return;
    }
    if (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && 'body' in err)) {
      res.status(400).json({ message: 'Invalid JSON request body.' });
      return;
    }
    const status = err.statusCode || err.status || 500;
    if (status >= 500) {
      console.error('Unhandled server error:', err.message);
    }
    res.status(status).json({
      message: status >= 500 ? 'Internal server error. Please try again.' : err.message || 'Request failed.',
    });
  });

  // -------------------------------------------------------------------------
  // Frontend Dev Server (Vite) / Production Static Serving
  // -------------------------------------------------------------------------

  const isVercel = Boolean(process.env.VERCEL);
  const distDir = path.resolve(process.cwd(), 'dist');
  const hasFrontendConfig = fs.existsSync(
    path.resolve(process.cwd(), 'frontend', 'vite.config.ts')
  );

  if (!IS_PROD && !isVercel && hasFrontendConfig) {
    const vitePkg = 'vite';
    const { createServer: createViteServer } = await import(vitePkg);
    const vite = await createViteServer({
      configFile: path.resolve(process.cwd(), 'frontend', 'vite.config.ts'),
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (!isVercel && fs.existsSync(path.join(distDir, 'index.html'))) {
    // Serve gzipped JS/CSS/SVG assets on self-hosted production servers when client supports gzip
    const COMPRESSIBLE_EXT_MIME: Record<string, string> = {
      '.js': 'application/javascript; charset=utf-8',
      '.mjs': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.svg': 'image/svg+xml',
      '.json': 'application/json; charset=utf-8',
    };
    const gzipAssetCache = new Map<string, Buffer>();
    app.get('/assets/*', (req, res, next) => {
      if (!/\bgzip\b/i.test(String(req.headers['accept-encoding'] || ''))) {
        next();
        return;
      }
      const ext = path.extname(req.path).toLowerCase();
      const mime = COMPRESSIBLE_EXT_MIME[ext];
      if (!mime) {
        next();
        return;
      }
      const resolved = path.resolve(distDir, `.${req.path}`);
      if (!resolved.startsWith(path.join(distDir, 'assets') + path.sep) || !fs.existsSync(resolved)) {
        next();
        return;
      }
      try {
        let compressed = gzipAssetCache.get(resolved);
        if (!compressed) {
          compressed = zlib.gzipSync(fs.readFileSync(resolved), { level: 6 });
          gzipAssetCache.set(resolved, compressed);
        }
        res.setHeader('Content-Type', mime);
        res.setHeader('Content-Encoding', 'gzip');
        res.setHeader('Content-Length', String(compressed.length));
        res.setHeader('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
        res.append('Vary', 'Accept-Encoding');
        res.send(compressed);
      } catch {
        next();
      }
    });

    app.use(
      express.static(distDir, {
        maxAge: '1h',
        setHeaders(res, filePath) {
          if (filePath.includes(`${path.sep}assets${path.sep}`)) {
            res.setHeader('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
          } else if (filePath.endsWith('index.html')) {
            res.setHeader('Cache-Control', 'no-cache');
          }
        },
      })
    );
    app.get('*', (_req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    app.get('/', (_req, res) => {
      res.json({
        name: 'GreenBasket API',
        status: 'ok',
        health: '/api/health',
      });
    });
    app.use((_req, res) => {
      res.status(404).json({ message: 'Route not found.' });
    });
  }

  return app;
}

export async function startServer() {
  const app = await createApp();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`GreenBasket server listening on http://localhost:${PORT}`);
  });
}
