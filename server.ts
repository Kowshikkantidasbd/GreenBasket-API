/**
 * GreenBasket Express API Server
 *
 * Route map:
 * - Health & Public Config:  /api/health, /api/auth/providers, /api/payments/config
 * - Image Upload (ImgBB):    POST /api/upload (manager/admin only)
 * - Auth & Profile:          /api/auth/*, /api/better-auth/*, /api/profile
 * - Storefront & Catalog:    /api/stores, /api/products, /api/products/:id/reviews
 * - Cart, Wishlist, Coupons: /api/cart, /api/wishlist, /api/coupons/validate
 * - Orders & Stripe:         /api/orders, /api/payments/*
 * - Role Dashboards:         /api/customer/*, /api/manager/*, /api/admin/*
 * - Gemini AI Assistant:     POST /api/ai/assistant
 */

import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import dotenv from 'dotenv';
import { toNodeHandler, fromNodeHeaders } from 'better-auth/node';
import {
  attachOptionalUser,
  auth,
  clearSessionCookie,
  createCorsMiddleware,
  hashPassword,
  isGoogleOAuthConfigured,
  requireAuth,
  requireRole,
  setSessionCookie,
  signAuthToken,
  verifyPassword,
  type AuthenticatedRequest,
} from './auth.ts';
import {
  generateId,
  getDb,
  getStorageEngine,
  initDb,
  saveDb,
  toPublicUser,
  type CartItem,
  type OrderRecord,
  type OrderStatus,
  type PaymentMethod,
  type ProductRecord,
  type StoreRecord,
  type TransactionRecord,
  type UserRecord,
} from './db.ts';
import {
  aggregateAdminOverview,
  aggregateCategoryBreakdown,
  aggregateCustomerOverview,
  aggregateManagerOverview,
  aggregateSalesTrend,
  createStripeCheckoutSession,
  filterAndPaginateProducts,
  getCallbackBaseUrls,
  hasValidImageMagicBytes,
  isImgbbConfigured,
  isStripeConfigured,
  runGroceryAssistant,
  uploadBufferToImgbb,
  verifyStripeCheckoutSession,
} from './services.ts';
import {
  calculateOrderTotals,
  getEffectiveUnitPrice,
  validatePassword,
} from '../frontend/src/lib/pricing.ts';
import multer from 'multer';

const BACKEND_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(BACKEND_DIR, '..');

dotenv.config({ path: path.join(ROOT_DIR, '.env') });
dotenv.config({ path: path.join(ROOT_DIR, '.env.local'), override: true });
dotenv.config({ path: path.join(BACKEND_DIR, '.env') });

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

export async function startServer() {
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
    express.static(path.join(ROOT_DIR, 'frontend', 'src', 'assets', 'images'), {
      maxAge: '1d',
      setHeaders(res) {
        res.setHeader('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
      },
    })
  );
  app.use('/api', attachOptionalUser);

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    const db = getDb();
    res.json({
      ok: true,
      service: 'GreenBasket API',
      authEngine: 'BetterAuth + JWT Session',
      storageEngine: getStorageEngine(),
      products: db.products.length,
      stores: db.stores.length,
    });
  });

  // Expose non-secret auth capabilities for client Google Sign-In routing
  app.get('/api/auth/providers', (_req, res) => {
    res.json({
      betterAuthBasePath: '/api/better-auth',
      googleOAuthConfigured: isGoogleOAuthConfigured(),
    });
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
  app.post('/api/auth/claim-admin', (req, res) => {
    const db = getDb();
    if (process.env.ADMIN_PASSCODE?.trim()) {
      res.status(403).json({ message: 'Admin passcode is managed by environment configuration.' });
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

    if (!cleanEmail || !cleanEmail.includes('@')) {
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

    const adminUser: UserRecord = {
      _id: generateId('user_admin'),
      name: cleanName,
      email: cleanEmail,
      passwordHash: hashPassword(cleanPass),
      photoUrl: '',
      role: 'admin',
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    db.users.push(adminUser);
    saveDb(db);

    const publicUser = toPublicUser(adminUser);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token, req);
    res.status(201).json({ user: publicUser, token });
  });

  // Register (Normal User or Store Manager)
  app.post('/api/auth/register', async (req, res) => {
    const db = getDb();
    const { name, email, photoUrl, password, role, storeName } = req.body ?? {};

    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPhoto = String(photoUrl || '').trim();
    const cleanPassword = String(password || '');
    const selectedRole = role === 'manager' ? 'manager' : 'customer';

    if (!cleanName || cleanName.length < 2) {
      res.status(400).json({ message: 'Full name must be at least 2 characters.' });
      return;
    }
    if (!cleanEmail || !cleanEmail.includes('@')) {
      res.status(400).json({ message: 'Please enter a valid email address.' });
      return;
    }
    if (!isSafeHttpUrl(cleanPhoto)) {
      res.status(400).json({ message: 'Photo URL must be a valid http(s) URL.' });
      return;
    }
    const pwCheck = validatePassword(cleanPassword);
    if (!pwCheck.valid) {
      res.status(400).json({ message: pwCheck.errors[0], errors: pwCheck.errors });
      return;
    }
    if (db.users.some((u) => u.email.toLowerCase() === cleanEmail)) {
      res.status(409).json({ message: 'An account with this email already exists.' });
      return;
    }

    let assignedStoreId: string | undefined;
    let assignedStoreName: string | undefined;

    if (selectedRole === 'manager') {
      const requestedStoreName = String(storeName || `${cleanName}'s Market`).trim();
      const newStore: StoreRecord = {
        _id: generateId('store'),
        name: requestedStoreName,
        slug: requestedStoreName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''),
        neighborhood: 'Local Partner Store',
        description: 'Fresh neighborhood grocery partner on GreenBasket.',
        deliveryEta: '35–50 min',
        rating: 4.8,
        isActive: true,
      };
      const userId = generateId('user');
      newStore.managerId = userId;
      db.stores.push(newStore);
      assignedStoreId = newStore._id;
      assignedStoreName = newStore.name;

      const newUser: UserRecord = {
        _id: userId,
        name: cleanName,
        email: cleanEmail,
        passwordHash: hashPassword(cleanPassword),
        photoUrl: cleanPhoto,
        role: 'manager',
        storeId: assignedStoreId,
        storeName: assignedStoreName,
        isActive: true,
        createdAt: new Date().toISOString(),
      };
      db.users.push(newUser);
      saveDb(db);

      try {
        await auth.api.signUpEmail({
          body: {
            name: cleanName,
            email: cleanEmail,
            password: cleanPassword,
            role: 'manager',
            storeId: assignedStoreId,
            storeName: assignedStoreName,
            isActive: true,
          },
        });
      } catch {
        // Non-blocking BetterAuth mirror
      }

      res.status(201).json({
        message: 'Registration successful! Please sign in.',
        user: toPublicUser(newUser),
      });
      return;
    }

    const newCustomer: UserRecord = {
      _id: generateId('user'),
      name: cleanName,
      email: cleanEmail,
      passwordHash: hashPassword(cleanPassword),
      photoUrl: cleanPhoto,
      role: 'customer',
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    db.users.push(newCustomer);
    saveDb(db);

    try {
      await auth.api.signUpEmail({
        body: {
          name: cleanName,
          email: cleanEmail,
          password: cleanPassword,
          role: 'customer',
          isActive: true,
        },
      });
    } catch {
      // Non-blocking BetterAuth mirror
    }

    res.status(201).json({
      message: 'Registration successful! Please sign in.',
      user: toPublicUser(newCustomer),
    });
  });

  // Login (Email + Password)
  app.post('/api/auth/login', (req, res) => {
    const db = getDb();
    const { email, password } = req.body ?? {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPassword = String(password || '');

    if (!cleanEmail || !cleanPassword) {
      res.status(400).json({ message: 'Email and password are required.' });
      return;
    }

    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    const existing = db.users.find((u) => u.email.toLowerCase() === cleanEmail);

    if (envPasscode && cleanPassword === envPasscode && (!existing || existing.role === 'admin')) {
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
          createdAt: new Date().toISOString(),
        };
        db.users.push(adminUser);
        saveDb(db);
      }
      const publicUser = toPublicUser(adminUser);
      const token = signAuthToken(publicUser);
      setSessionCookie(res, token, req);
      res.json({ user: publicUser, token });
      return;
    }

    if (!existing || !verifyPassword(cleanPassword, existing.passwordHash)) {
      res.status(401).json({ message: 'Invalid email or password.' });
      return;
    }
    if (!existing.isActive) {
      res.status(403).json({ message: 'Your account has been deactivated. Contact an administrator.' });
      return;
    }

    const publicUser = toPublicUser(existing);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token, req);
    res.json({ user: publicUser, token });
  });

  // Demo quick sign-in for Customer or Store Manager
  app.post('/api/auth/demo-login', (req, res) => {
    const db = getDb();
    const role = req.body?.role === 'manager' ? 'manager' : 'customer';
    const user =
      role === 'manager'
        ? db.users.find((u) => u._id === 'user_mgr_meadowbrook') ||
          db.users.find((u) => u.role === 'manager' && u.isActive)
        : db.users.find((u) => u._id === 'user_cust_demo') ||
          db.users.find((u) => u.role === 'customer' && u.isActive);

    if (!user) {
      res.status(404).json({ message: 'Demo account unavailable.' });
      return;
    }
    if (!user.isActive) {
      res.status(403).json({ message: 'This demo account is currently deactivated.' });
      return;
    }

    const publicUser = toPublicUser(user);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token, req);
    res.json({ user: publicUser, token });
  });

  // Google Social Login preview fallback endpoint (when GOOGLE_CLIENT_ID/SECRET are not set)
  app.post('/api/auth/google', (req, res) => {
    const db = getDb();
    const name = String(req.body?.name || 'Google Shopper').trim();
    const email = String(req.body?.email || 'google.shopper@greenbasket.app').trim().toLowerCase();
    const photoUrl = String(req.body?.photoUrl || '').trim();
    const requestedRole = req.body?.role === 'manager' ? 'manager' : 'customer';

    if (!email.includes('@')) {
      res.status(400).json({ message: 'Valid email required for Google login.' });
      return;
    }

    let user = db.users.find((u) => u.email.toLowerCase() === email);
    if (!user) {
      let storeId: string | undefined;
      let storeName: string | undefined;
      const userId = generateId('user_google');
      if (requestedRole === 'manager') {
        const store: StoreRecord = {
          _id: generateId('store'),
          name: `${name}'s Fresh Store`,
          slug: `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-fresh-store`,
          neighborhood: 'Partner District',
          description: 'Neighborhood grocery partner.',
          deliveryEta: '35–50 min',
          rating: 4.8,
          managerId: userId,
          isActive: true,
        };
        db.stores.push(store);
        storeId = store._id;
        storeName = store.name;
      }
      user = {
        _id: userId,
        name,
        email,
        passwordHash: '',
        photoUrl: isSafeHttpUrl(photoUrl) ? photoUrl : '',
        role: requestedRole,
        storeId,
        storeName,
        isActive: true,
        createdAt: new Date().toISOString(),
      };
      db.users.push(user);
      saveDb(db);
    }

    if (!user.isActive) {
      res.status(403).json({ message: 'Your account is deactivated.' });
      return;
    }

    const publicUser = toPublicUser(user);
    const token = signAuthToken(publicUser);
    setSessionCookie(res, token, req);
    res.json({ user: publicUser, token });
  });

  app.post('/api/auth/forgot-password', (req, res) => {
    const db = getDb();
    const cleanEmail = String(req.body?.email || '').trim().toLowerCase();
    const newPassword = String(req.body?.newPassword || '');
    if (!cleanEmail) {
      res.status(400).json({ message: 'Please enter your account email address.' });
      return;
    }
    const user = db.users.find((u) => u.email.toLowerCase() === cleanEmail);
    if (!user) {
      res.json({ message: 'If an account matches that email, password reset instructions have been processed.' });
      return;
    }
    if (newPassword) {
      const check = validatePassword(newPassword);
      if (!check.valid) {
        res.status(400).json({ message: check.errors[0] });
        return;
      }
      user.passwordHash = hashPassword(newPassword);
      saveDb(db);
      res.json({ message: 'Your password has been updated. You can now log in.' });
      return;
    }
    res.json({
      message: 'Account verified. Enter your new password below to complete the reset.',
      canReset: true,
    });
  });

  app.post('/api/auth/logout', async (req, res) => {
    try {
      await auth.api.signOut({ headers: fromNodeHeaders(req.headers) });
    } catch {
      // Ignore if no BetterAuth session cookie was active
    }
    clearSessionCookie(res, req);
    res.json({ ok: true });
  });

  // Update own profile
  app.patch('/api/profile', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const user = db.users.find((u) => u._id === req.user!._id);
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
    saveDb(db);
    res.json({ user: toPublicUser(user) });
  });

  // -------------------------------------------------------------------------
  // Public Stores & Product Catalog
  // -------------------------------------------------------------------------

  app.get('/api/stores', (_req, res) => {
    const db = getDb();
    res.json({ stores: db.stores.filter((s) => s.isActive) });
  });

  // Update Store Profile & Cover Photo (only assigned Store Manager or Admin)
  app.patch('/api/stores/:id', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const store = db.stores.find((s) => s._id === req.params.id);
    if (!store) {
      res.status(404).json({ message: 'Store not found.' });
      return;
    }
    const isAdmin = req.user!.role === 'admin';
    const isOwnerManager =
      req.user!.role === 'manager' &&
      (req.user!.storeId === store._id || store.managerId === req.user!._id);
    if (!isAdmin && !isOwnerManager) {
      res.status(403).json({ message: 'Only the store manager or an admin can update this store profile.' });
      return;
    }

    const { coverPhotoUrl, logoUrl, description, neighborhood, deliveryEta } = req.body ?? {};
    if (typeof coverPhotoUrl === 'string') {
      if (!isSafeHttpUrl(coverPhotoUrl.trim())) {
        res.status(400).json({ message: 'Cover photo URL must be a valid http(s) URL or local path.' });
        return;
      }
      store.coverPhotoUrl = coverPhotoUrl.trim();
    }
    if (typeof logoUrl === 'string') {
      if (!isSafeHttpUrl(logoUrl.trim())) {
        res.status(400).json({ message: 'Logo URL must be a valid http(s) URL or local path.' });
        return;
      }
      store.logoUrl = logoUrl.trim();
    }
    if (typeof description === 'string' && description.trim()) {
      store.description = description.trim();
    }
    if (typeof neighborhood === 'string' && neighborhood.trim()) {
      store.neighborhood = neighborhood.trim();
    }
    if (typeof deliveryEta === 'string' && deliveryEta.trim()) {
      store.deliveryEta = deliveryEta.trim();
    }

    saveDb(db);
    res.json({ store });
  });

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
    res.json(result);
  });

  app.get('/api/products/:id', (req, res) => {
    const db = getDb();
    const product = db.products.find((p) => p._id === req.params.id);
    if (!product) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    const store = db.stores.find((s) => s._id === product.storeId) || null;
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
    res.json({ product, store, reviews, avgRating, relatedProducts });
  });

  // -------------------------------------------------------------------------
  // Cart, Wishlist & Coupons
  // -------------------------------------------------------------------------

  app.get('/api/cart', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const items = db.carts[req.user!._id] ?? [];
    res.json({ items });
  });

  app.put('/api/cart', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
    const sanitized: CartItem[] = [];
    const seenIds = new Set<string>();
    for (const item of rawItems) {
      const product = db.products.find((p) => p._id === item.productId);
      if (!product || product.stock <= 0 || seenIds.has(product._id)) continue;
      seenIds.add(product._id);
      const qty = Math.max(1, Math.min(product.stock, Math.floor(Number(item.quantity) || 1)));
      sanitized.push({
        productId: product._id,
        name: product.name,
        imageUrl: product.imageUrl,
        storeId: product.storeId,
        storeName: product.storeName,
        unit: product.unit,
        unitPrice: getEffectiveUnitPrice(product),
        regularPrice: product.regularPrice,
        quantity: qty,
        stock: product.stock,
      });
    }
    db.carts[req.user!._id] = sanitized;
    saveDb(db);
    res.json({ items: sanitized });
  });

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
        db.carts[txn.customerId] = [];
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
    const primaryOrder = db.orders.find((o) => o._id === primaryTxn.orderId) || null;
    return { primaryTxn, primaryOrder, groupTxns };
  };

  // Place Order & Initiate Payment (strictly server-calculated totals)
  app.post('/api/orders', requireAuth, async (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const { items, deliveryInfo, paymentMethod, couponCode } = req.body ?? {};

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
      db.carts[req.user!._id] = [];
      saveDb(db);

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

  app.get('/api/customer/dashboard', requireAuth, (req: AuthenticatedRequest, res) => {
    const db = getDb();
    const overview = aggregateCustomerOverview({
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
    if (order.orderStatus === 'Cancelled') {
      res.status(400).json({ message: 'This order is already cancelled.' });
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
    (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const storeId = req.user!.storeId;
      if (!storeId) {
        res.status(400).json({ message: 'No store assigned to this manager account.' });
        return;
      }
      const overview = aggregateManagerOverview({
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
      const store = db.stores.find((s) => s._id === storeId) || null;
      res.json({ overview, products, orders, salesChart, categoryChart, store });
    }
  );

  app.post(
    '/api/manager/products',
    requireAuth,
    requireRole('manager'),
    (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const storeId = req.user!.storeId;
      const store = db.stores.find((s) => s._id === storeId);
      if (!store) {
        res.status(400).json({ message: 'Assigned store not found.' });
        return;
      }
      const { name, category, description, unit, regularPrice, discountedPrice, stock, imageUrl } =
        req.body ?? {};
      const cleanName = String(name || '').trim();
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
      if (!isSafeHttpUrl(cleanImg)) {
        res.status(400).json({ message: 'Image URL must be a relative path or http(s) URL.' });
        return;
      }

      const product: ProductRecord = {
        _id: generateId('prod'),
        name: cleanName,
        category: cleanCat,
        description: cleanDesc,
        unit: cleanUnit,
        regularPrice: Math.round(price * 100) / 100,
        discountedPrice: disc && disc > 0 && disc < price ? Math.round(disc * 100) / 100 : null,
        stock: stockNum,
        storeId: store._id,
        storeName: store.name,
        imageUrl: cleanImg,
        isFeatured: true,
        createdAt: new Date().toISOString(),
      };
      db.products.unshift(product);
      saveDb(db);
      res.status(201).json({ product });
    }
  );

  app.patch(
    '/api/manager/products/:id',
    requireAuth,
    requireRole('manager'),
    (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const product = db.products.find(
        (p) => p._id === req.params.id && p.storeId === req.user!.storeId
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
    (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const idx = db.products.findIndex(
        (p) => p._id === req.params.id && p.storeId === req.user!.storeId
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
    (req: AuthenticatedRequest, res) => {
      const db = getDb();
      const order = db.orders.find(
        (o) => o._id === req.params.id && o.storeId === req.user!.storeId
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
      order.orderStatus = nextStatus;
      if (nextStatus === 'Delivered' && order.paymentMethod === 'COD') {
        order.paymentStatus = 'Paid';
        const txn = db.transactions.find((t) => t.orderId === order._id);
        if (txn) txn.paymentStatus = 'Paid';
      }
      order.updatedAt = new Date().toISOString();
      saveDb(db);
      res.json({ order });
    }
  );

  // -------------------------------------------------------------------------
  // Admin Dashboard & Platform Controls
  // -------------------------------------------------------------------------

  app.get('/api/admin/dashboard', requireAuth, requireRole('admin'), (req, res) => {
    const db = getDb();
    const overview = aggregateAdminOverview({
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
    (req, res) => {
      const db = getDb();
      const manager = db.users.find((u) => u._id === req.params.id && u.role === 'manager');
      if (!manager) {
        res.status(404).json({ message: 'Store Manager not found.' });
        return;
      }
      manager.isActive = !manager.isActive;
      saveDb(db);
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
  // Gemini AI Grocery Assistant
  // -------------------------------------------------------------------------

  app.post('/api/ai/assistant', async (req, res) => {
    try {
      const db = getDb();
      const message = String(req.body?.message || '').trim();
      const history = Array.isArray(req.body?.history) ? req.body.history : [];
      if (!message) {
        res.status(400).json({ message: 'Please enter a grocery question.' });
        return;
      }
      const result = await runGroceryAssistant({
        message,
        history,
        products: db.products,
      });
      const suggestedProducts = db.products.filter((p) =>
        result.suggestedProductIds.includes(p._id)
      );
      res.json({
        reply: result.reply,
        suggestedProducts,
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

  // -------------------------------------------------------------------------
  // Frontend Dev Server (Vite) / Production Static Serving
  // -------------------------------------------------------------------------

  if (!IS_PROD) {
    const vite = await createViteServer({
      configFile: path.join(ROOT_DIR, 'frontend', 'vite.config.ts'),
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(ROOT_DIR, 'dist');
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
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`GreenBasket server listening on http://localhost:${PORT}`);
  });
}
