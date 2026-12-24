/**
 * GreenBasket API Proxy Router (`backend/proxy.ts`)
 *
 * Centralizes proxy endpoints for:
 * - Partner Store Profiles: `/api/stores`, `/api/stores/:id`, `/api/proxy/stores`, `/api/proxy/stores/:id`
 * - Cart & Add to Cart:     `/api/cart*`, `/api/proxy/cart*`
 * - Activity Notifications: `/api/notifications*`, `/api/proxy/notifications*`
 *
 * Keeping `/api/*` and `/api/proxy/*` bound to the same handlers preserves
 * full backwards compatibility for existing frontend clients while isolating
 * store-profile, cart, and notification proxy logic in a single module.
 */

import express from 'express';
import { requireAuth, type AuthenticatedRequest } from './auth.js';
import {
  addNotificationForUser,
  clearNotificationsForUser,
  getDb,
  getNotificationsForUser,
  markAllNotificationsRead,
  markNotificationRead,
  saveDb,
  saveDbAndSync,
  type CartItem,
  type NotificationVariant,
  type ProductRecord,
} from './db.js';
import { getEffectiveUnitPrice } from './pricing.js';

function toSanitizedCartItem(product: ProductRecord, rawQty: unknown): CartItem {
  const qty = Math.max(1, Math.min(product.stock, Math.floor(Number(rawQty) || 1)));
  return {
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
  };
}

export interface ProxyCatalogSnapshot {
  revision: number;
  storesJson: string;
}

export interface ProxyRouterDeps {
  getCatalogSnapshot: () => ProxyCatalogSnapshot;
  sendCachedJson: (
    req: express.Request,
    res: express.Response,
    etag: string,
    jsonBody: string,
    seconds?: number
  ) => void;
  isSafeHttpUrl: (url: string) => boolean;
}

export function createProxyRouter(deps: ProxyRouterDeps): express.Router {
  const router = express.Router();
  const { getCatalogSnapshot, sendCachedJson, isSafeHttpUrl } = deps;

  // -------------------------------------------------------------------------
  // Partner Store Profile Proxy
  // -------------------------------------------------------------------------

  const handleListStores: express.RequestHandler = (req, res) => {
    const snap = getCatalogSnapshot();
    sendCachedJson(req, res, `W/"str-${snap.revision}"`, snap.storesJson, 30);
  };

  const handleGetStoreProfile: express.RequestHandler = (req, res) => {
    const storeId = String(req.params.id || '').trim();
    if (!storeId) {
      res.status(400).json({ message: 'Store ID is required.' });
      return;
    }
    const db = getDb();
    const store = db.stores.find((s) => s._id === storeId);
    if (!store) {
      res.status(404).json({ message: 'Store not found.' });
      return;
    }
    const snap = getCatalogSnapshot();
    const productCount = db.products.filter((p) => p.storeId === store._id).length;
    const payload = JSON.stringify({ store, productCount });
    sendCachedJson(req, res, `W/"store-${store._id}-${snap.revision}"`, payload, 30);
  };

  const handleUpdateStoreProfile = async (req: AuthenticatedRequest, res: express.Response) => {
    const storeId = String(req.params.id || '').trim();
    const db = getDb();
    const store = db.stores.find((s) => s._id === storeId);
    if (!store) {
      res.status(404).json({ message: 'Store not found.' });
      return;
    }

    const isAdmin = req.user!.role === 'admin';
    const isOwnerManager =
      req.user!.role === 'manager' &&
      (req.user!.storeId === store._id || store.managerId === req.user!._id);
    if (!isAdmin && !isOwnerManager) {
      res.status(403).json({
        message: 'Only the store manager or an admin can update this store profile.',
      });
      return;
    }

    const { coverPhotoUrl, logoUrl, description, neighborhood, deliveryEta } = req.body ?? {};
    if (typeof coverPhotoUrl === 'string') {
      if (!isSafeHttpUrl(coverPhotoUrl.trim())) {
        res
          .status(400)
          .json({ message: 'Cover photo URL must be a valid http(s) URL or local path.' });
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

    await saveDbAndSync(db, { store });
    res.json({ store });
  };

  router.get(['/stores', '/proxy/stores'], handleListStores);
  router.get(['/stores/:id', '/proxy/stores/:id'], handleGetStoreProfile);
  router.patch(['/stores/:id', '/proxy/stores/:id'], requireAuth, handleUpdateStoreProfile);

  // -------------------------------------------------------------------------
  // Cart & Add-to-Cart Proxy (scoped per signed-in user)
  // -------------------------------------------------------------------------

  const handleGetCart = (req: AuthenticatedRequest, res: express.Response) => {
    const db = getDb();
    const items = db.carts[req.user!._id] ?? [];
    res.json({ items });
  };

  const handleSyncCart = (req: AuthenticatedRequest, res: express.Response) => {
    const db = getDb();
    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
    const sanitized: CartItem[] = [];
    const seenIds = new Set<string>();
    for (const item of rawItems) {
      const product = db.products.find((p) => p._id === item?.productId);
      if (!product || product.stock <= 0 || seenIds.has(product._id)) continue;
      seenIds.add(product._id);
      sanitized.push(toSanitizedCartItem(product, item?.quantity));
    }
    db.carts[req.user!._id] = sanitized;
    saveDb(db);
    res.json({ items: sanitized });
  };

  const handleAddToCart = (req: AuthenticatedRequest, res: express.Response) => {
    const productId = String(req.body?.productId || '').trim();
    if (!productId) {
      res.status(400).json({ message: 'Product ID is required.' });
      return;
    }
    const db = getDb();
    const product = db.products.find((p) => p._id === productId);
    if (!product) {
      res.status(404).json({ message: 'Product not found.' });
      return;
    }
    if (product.stock <= 0) {
      res.status(400).json({ message: `${product.name} is currently out of stock.` });
      return;
    }

    const userCart = [...(db.carts[req.user!._id] ?? [])];
    const requestedQty = Math.max(1, Math.floor(Number(req.body?.quantity) || 1));
    const existingIdx = userCart.findIndex((i) => i.productId === product._id);
    if (existingIdx >= 0) {
      const nextQty = Math.min(product.stock, userCart[existingIdx].quantity + requestedQty);
      userCart[existingIdx] = toSanitizedCartItem(product, nextQty);
    } else {
      userCart.push(toSanitizedCartItem(product, requestedQty));
    }
    db.carts[req.user!._id] = userCart;
    saveDb(db);
    res.status(200).json({ items: userCart });
  };

  const handleRemoveCartItem = (req: AuthenticatedRequest, res: express.Response) => {
    const productId = String(req.params.productId || '').trim();
    if (!productId) {
      res.status(400).json({ message: 'Product ID is required.' });
      return;
    }
    const db = getDb();
    const nextCart = (db.carts[req.user!._id] ?? []).filter((i) => i.productId !== productId);
    db.carts[req.user!._id] = nextCart;
    saveDb(db);
    res.json({ items: nextCart });
  };

  const handleClearCart = (req: AuthenticatedRequest, res: express.Response) => {
    const db = getDb();
    db.carts[req.user!._id] = [];
    saveDb(db);
    res.json({ items: [] });
  };

  router.get(['/cart', '/proxy/cart'], requireAuth, handleGetCart);
  router.put(['/cart', '/proxy/cart'], requireAuth, handleSyncCart);
  router.post(['/cart/items', '/proxy/cart/items'], requireAuth, handleAddToCart);
  router.delete(
    ['/cart/items/:productId', '/proxy/cart/items/:productId'],
    requireAuth,
    handleRemoveCartItem
  );
  router.delete(['/cart', '/proxy/cart'], requireAuth, handleClearCart);

  // -------------------------------------------------------------------------
  // Activity Notifications Proxy (scoped per signed-in user)
  // -------------------------------------------------------------------------

  const handleListNotifications = async (req: AuthenticatedRequest, res: express.Response) => {
    try {
      const notifications = await getNotificationsForUser(req.user!._id);
      res.json({ notifications });
    } catch {
      res.status(500).json({ message: 'Unable to load notifications.' });
    }
  };

  const handleCreateNotification = async (req: AuthenticatedRequest, res: express.Response) => {
    try {
      const rawMessage = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
      if (!rawMessage) {
        res.status(400).json({ message: 'Notification message is required.' });
        return;
      }
      const rawVariant = req.body?.variant;
      const variant: NotificationVariant =
        rawVariant === 'success' || rawVariant === 'error' || rawVariant === 'info'
          ? rawVariant
          : 'info';
      const rawId =
        typeof req.body?.id === 'string' ? req.body.id.trim().slice(0, 120) : undefined;
      const rawCreatedAt =
        typeof req.body?.createdAt === 'string' && !Number.isNaN(Date.parse(req.body.createdAt))
          ? req.body.createdAt
          : undefined;

      const notification = await addNotificationForUser(req.user!._id, {
        id: rawId,
        message: rawMessage.slice(0, 300),
        variant,
        createdAt: rawCreatedAt,
      });
      res.status(201).json({ notification });
    } catch {
      res.status(500).json({ message: 'Unable to save notification.' });
    }
  };

  const handleMarkNotificationRead = async (req: AuthenticatedRequest, res: express.Response) => {
    try {
      const notifId = String(req.params.id || '').trim().slice(0, 120);
      if (!notifId) {
        res.status(400).json({ message: 'Notification ID is required.' });
        return;
      }
      await markNotificationRead(req.user!._id, notifId);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ message: 'Unable to update notification.' });
    }
  };

  const handleMarkAllNotificationsRead = async (
    req: AuthenticatedRequest,
    res: express.Response
  ) => {
    try {
      await markAllNotificationsRead(req.user!._id);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ message: 'Unable to mark notifications as read.' });
    }
  };

  const handleClearNotifications = async (req: AuthenticatedRequest, res: express.Response) => {
    try {
      await clearNotificationsForUser(req.user!._id);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ message: 'Unable to clear notifications.' });
    }
  };

  router.get(['/notifications', '/proxy/notifications'], requireAuth, handleListNotifications);
  router.post(['/notifications', '/proxy/notifications'], requireAuth, handleCreateNotification);
  router.patch(
    ['/notifications/:id/read', '/proxy/notifications/:id/read'],
    requireAuth,
    handleMarkNotificationRead
  );
  router.post(
    ['/notifications/read-all', '/proxy/notifications/read-all'],
    requireAuth,
    handleMarkAllNotificationsRead
  );
  router.delete(
    ['/notifications', '/proxy/notifications'],
    requireAuth,
    handleClearNotifications
  );

  return router;
}
