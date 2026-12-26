import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MongoClient, type Db, type AnyBulkWriteOperation } from 'mongodb';

export type UserRole = 'admin' | 'manager' | 'customer';

export type OrderStatus =
  | 'Pending'
  | 'Confirmed'
  | 'Processing'
  | 'Ready for Delivery'
  | 'Out for Delivery'
  | 'Delivered'
  | 'Cancelled';

export type PaymentStatus = 'Paid' | 'Unpaid' | 'Failed' | 'Cancelled';

export type PaymentMethod = 'COD' | 'Stripe';

export interface UserRecord {
  _id: string;
  name: string;
  email: string;
  passwordHash: string;
  authProvider?: 'password' | 'google';
  photoUrl: string;
  coverPhotoUrl?: string;
  role: UserRole;
  storeId?: string;
  storeName?: string;
  isActive: boolean;
  phone?: string;
  address?: string;
  createdAt: string;
  lastLoginAt?: string;
}

export interface PublicUser {
  _id: string;
  name: string;
  email: string;
  photoUrl: string;
  coverPhotoUrl?: string;
  role: UserRole;
  storeId?: string;
  storeName?: string;
  isActive: boolean;
  phone?: string;
  address?: string;
  createdAt: string;
  lastLoginAt?: string;
}

export interface StoreRecord {
  _id: string;
  name: string;
  slug: string;
  neighborhood: string;
  description: string;
  deliveryEta: string;
  rating: number;
  managerId?: string;
  coverPhotoUrl?: string;
  logoUrl?: string;
  isActive: boolean;
}

export interface ProductRecord {
  _id: string;
  sku?: string;
  name: string;
  category: string;
  description: string;
  unit: string;
  regularPrice: number;
  discountedPrice: number | null;
  stock: number;
  storeId: string;
  storeName: string;
  imageUrl: string;
  isFeatured: boolean;
  origin?: string;
  shelfLife?: string;
  storageTip?: string;
  nutritionHighlights?: string[];
  createdAt: string;
}

export interface CartItem {
  productId: string;
  name: string;
  imageUrl: string;
  storeId: string;
  storeName: string;
  unit: string;
  unitPrice: number;
  regularPrice: number;
  quantity: number;
  stock: number;
}

export interface OrderItem {
  productId: string;
  name: string;
  imageUrl: string;
  unit: string;
  unitPrice: number;
  quantity: number;
  lineTotal: number;
}

export interface DeliveryInfo {
  customerName: string;
  contactNumber: string;
  deliveryAddress: string;
  notes?: string;
}

export interface OrderRecord {
  _id: string;
  orderNumber: string;
  customerId: string;
  customerName: string;
  customerEmail: string;
  storeId: string;
  storeName: string;
  items: OrderItem[];
  subtotal: number;
  discountAmount: number;
  couponCode?: string;
  deliveryCharge: number;
  totalAmount: number;
  paymentMethod: PaymentMethod;
  paymentStatus: PaymentStatus;
  orderStatus: OrderStatus;
  transactionId: string;
  deliveryInfo: DeliveryInfo;
  paidAt?: string;
  gatewaySessionId?: string;
  checkoutSource?: 'cart' | 'buynow';
  createdAt: string;
  updatedAt: string;
}

export interface TransactionRecord {
  _id: string;
  transactionId: string;
  orderId: string;
  orderNumber: string;
  customerId: string;
  customerName: string;
  storeId: string;
  storeName: string;
  amount: number;
  paymentMethod: PaymentMethod;
  paymentStatus: PaymentStatus;
  paidAt?: string;
  gatewaySessionId?: string;
  createdAt: string;
}

export interface CouponRecord {
  _id: string;
  code: string;
  discountPercent: number;
  minOrderAmount: number;
  maxUses: number;
  usedCount: number;
  expiresAt: string;
  isActive: boolean;
  createdAt: string;
}

export interface ReviewRecord {
  _id: string;
  productId: string;
  userId: string;
  userName: string;
  userPhoto: string;
  rating: number;
  comment: string;
  createdAt: string;
}

export interface WishlistItem {
  userId: string;
  productId: string;
  createdAt: string;
}

export type NotificationVariant = 'success' | 'error' | 'info';

export interface NotificationRecord {
  id: string;
  userId: string;
  message: string;
  variant: NotificationVariant;
  createdAt: string;
  read: boolean;
}

let client: MongoClient | null = null;
let mongoDb: Db | null = null;
let syncQueue: Promise<void> = Promise.resolve();

interface CartDoc {
  _id: string;
  items: CartItem[];
}

function cleanMongoEnv(raw: string | undefined): string {
  let cleaned = raw?.trim() || '';
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"')) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'"))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned;
}

function safeEncodeCredentialPart(value: string): string {
  const decoded = value.replace(/%[0-9A-Fa-f]{2}/g, (match) => {
    try {
      return decodeURIComponent(match);
    } catch {
      return match;
    }
  });
  return encodeURIComponent(decoded);
}

export function normalizeMongoUriCredentials(uri: string): string {
  const match = uri.match(/^(mongodb(?:\+srv)?:\/\/)(.+)$/i);
  if (!match) return uri;
  const [, scheme, rest] = match;
  const hostMatch = rest.match(
    /^([\s\S]+)@((?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?(?:,(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?)*(?:[/?#][\s\S]*)?)$/
  );
  if (!hostMatch) return uri;
  const [, authSection, hostAndSuffix] = hostMatch;

  const colonIdx = authSection.indexOf(':');
  if (colonIdx < 0) {
    return `${scheme}${safeEncodeCredentialPart(authSection)}@${hostAndSuffix}`;
  }
  const rawUser = authSection.slice(0, colonIdx);
  const rawPass = authSection.slice(colonIdx + 1);
  return `${scheme}${safeEncodeCredentialPart(rawUser)}:${safeEncodeCredentialPart(rawPass)}@${hostAndSuffix}`;
}

export function extractMongoDbNameFromUri(uri: string): string | null {
  const match = uri.match(/^(?:mongodb(?:\+srv)?:\/\/)(?:[\s\S]+@)?[^/?#]+\/([^?#]+)/i);
  const rawDb = match?.[1]?.trim();
  if (!rawDb) return null;
  try {
    return decodeURIComponent(rawDb).trim() || null;
  } catch {
    return rawDb;
  }
}

function getEffectiveMongoDbName(uri: string): string {
  return cleanMongoEnv(process.env.MONGODB_DB_NAME) || extractMongoDbNameFromUri(uri) || 'greenbasket';
}

function inspectMongoUriIssues(uri: string): string | undefined {
  const match = uri.match(/^(mongodb(?:\+srv)?:\/\/)(.+)$/i);
  if (!match) return 'invalid-uri-scheme';
  const rest = match[2];
  const hostMatch = rest.match(
    /^([\s\S]+)@((?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?(?:,(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?)*(?:[/?#][\s\S]*)?)$/
  );
  if (!hostMatch) return 'missing-credentials-or-invalid-host';
  const rawAuth = hostMatch[1];
  const decodedAuth = (() => {
    try {
      return decodeURIComponent(rawAuth);
    } catch {
      return rawAuth;
    }
  })();
  if (/<[^>]+>/.test(decodedAuth) || decodedAuth.includes('<') || decodedAuth.includes('>')) {
    return 'angle-brackets-in-credentials';
  }
  if (/\s/.test(decodedAuth)) {
    return 'whitespace-in-credentials';
  }
  const colonIdx = rawAuth.indexOf(':');
  if (colonIdx < 0 || !rawAuth.slice(colonIdx + 1).trim()) {
    return 'missing-password';
  }
  if (/\s/.test(hostMatch[2])) {
    return 'whitespace-in-host';
  }
  return undefined;
}

function getMongoErrorCodeHint(err: unknown, uri: string): string | undefined {
  const issue = inspectMongoUriIssues(uri);
  if (issue) return issue;
  const e = err as { code?: number | string; codeName?: string };
  if (e?.code !== undefined && e?.code !== null) {
    return `mongo-code-${String(e.code)}${e.codeName ? `-${e.codeName}` : ''}`;
  }
  return undefined;
}

function getCleanMongoUri(): string {
  let uri = cleanMongoEnv(process.env.MONGODB_URI);
  if (/^MONGODB_URI\s*=/i.test(uri)) {
    uri = cleanMongoEnv(uri.replace(/^MONGODB_URI\s*=/i, ''));
  }
  return normalizeMongoUriCredentials(uri);
}

function fingerprintUri(uri: string): string {
  return uri ? crypto.createHash('sha256').update(uri).digest('hex').slice(0, 16) : '';
}

const TRANSIENT_RETRY_COOLDOWN_MS = 30_000;
const AUTH_RETRY_COOLDOWN_MS = 5 * 60_000;

let mongoLastStatus: 'not-configured' | 'connected' | 'connection-failed' = 'not-configured';
let mongoLastReason: string | undefined;
let mongoLastHint: string | undefined;
let mongoLastRetryAt = 0;
let mongoLastUriFingerprint = '';
let mongoLastLoggedReason: string | undefined;
let mongoConnectInFlight: Promise<boolean> | null = null;

export function resolveExistingDbNameCase(
  requestedDbName: string,
  existingDbNames: string[]
): string {
  const cleanRequested = requestedDbName.trim() || 'greenbasket';
  const targetLower = cleanRequested.toLowerCase();
  const exactMatch = existingDbNames.find((name) => name === cleanRequested);
  if (exactMatch) return exactMatch;
  const caseMatch = existingDbNames.find((name) => name.toLowerCase() === targetLower);
  return caseMatch || cleanRequested;
}

export function extractDbNameFromMongoCaseError(err: unknown): string | null {
  const msg = String((err as { message?: string })?.message || '');
  const match = msg.match(/already have:\s*\[([^\]]+)\]/i);
  return match?.[1]?.trim() || null;
}

function classifyMongoError(err: unknown): string {
  const e = err as { name?: string; code?: number | string; message?: string };
  const msg = String(e?.message || '').toLowerCase();
  if (e?.code === 13297 || msg.includes('already exists with different case')) {
    return 'db-case-mismatch';
  }
  if (
    e?.code === 8000 ||
    e?.code === 18 ||
    msg.includes('bad auth') ||
    msg.includes('authentication failed') ||
    msg.includes('scram')
  ) {
    return 'auth-failed';
  }
  if (msg.includes('querysrv') || msg.includes('enotfound') || msg.includes('erefused')) {
    return 'dns-error';
  }
  if (
    msg.includes('server selection timed out') ||
    msg.includes('replicasetnoprimary') ||
    msg.includes('whitelist') ||
    msg.includes('ssl alert') ||
    msg.includes('tlsv1 alert internal error') ||
    msg.includes('network')
  ) {
    return 'ip-not-whitelisted-or-unreachable';
  }
  return 'connection-error';
}

async function resolveMongoDbName(mongoClient: MongoClient, requestedDbName: string): Promise<string> {
  const cleanRequested = requestedDbName.trim() || 'greenbasket';
  try {
    const { databases } = await mongoClient.db('admin').admin().listDatabases({ nameOnly: true });
    const names = (databases || []).map((d) => d.name).filter(Boolean);
    const resolved = resolveExistingDbNameCase(cleanRequested, names);
    if (resolved !== cleanRequested) {
      console.log(`GreenBasket matched existing MongoDB database casing: "${resolved}" (instead of "${cleanRequested}").`);
    }
    return resolved;
  } catch {
    return cleanRequested;
  }
}

async function switchToExistingMongoDbIfCaseMismatch(err: unknown): Promise<boolean> {
  if (!client) return false;
  const existingName = extractDbNameFromMongoCaseError(err);
  if (!existingName) return false;
  if (mongoDb && mongoDb.databaseName === existingName) return false;
  console.log(`GreenBasket switched MongoDB database to existing casing: "${existingName}".`);
  mongoDb = client.db(existingName);
  activeEngine = 'mongodb';
  mongoLastStatus = 'connected';
  mongoLastReason = undefined;
  return true;
}

export function isMongoConfigured(): boolean {
  const uri = getCleanMongoUri();
  return Boolean(uri && /^mongodb(\+srv)?:\/\//i.test(uri));
}

export function getMongoDiagnostics(): {
  mongoConfigured: boolean;
  mongoStatus: 'not-configured' | 'connected' | 'connection-failed';
  mongoReason?: string;
  mongoHint?: string;
} {
  const configured = isMongoConfigured();
  const status = !configured ? 'not-configured' : mongoDb ? 'connected' : mongoLastStatus;
  return {
    mongoConfigured: configured,
    mongoStatus: status,
    ...(status === 'connection-failed' && mongoLastReason ? { mongoReason: mongoLastReason } : {}),
    ...(status === 'connection-failed' && mongoLastHint ? { mongoHint: mongoLastHint } : {}),
  };
}

async function ensureMongoIndexes(db: Db): Promise<void> {
  const createAll = (targetDb: Db) =>
    Promise.allSettled([
      targetDb.collection('users').createIndex({ email: 1 }, { unique: true, name: 'idx_users_email_unique' }),
      targetDb.collection('orders').createIndex({ orderNumber: 1 }, { unique: true, name: 'idx_orders_number_unique' }),
      targetDb.collection('orders').createIndex({ customerId: 1, createdAt: -1 }, { name: 'idx_orders_customer_date' }),
      targetDb.collection('orders').createIndex({ storeId: 1, createdAt: -1 }, { name: 'idx_orders_store_date' }),
      targetDb.collection('products').createIndex({ sku: 1 }, { unique: true, sparse: true, name: 'idx_products_sku_unique' }),
      targetDb.collection('products').createIndex({ storeId: 1 }, { name: 'idx_products_store' }),
      targetDb.collection('products').createIndex({ category: 1 }, { name: 'idx_products_category' }),
      targetDb.collection('coupons').createIndex({ code: 1 }, { unique: true, name: 'idx_coupons_code_unique' }),
      targetDb.collection('reviews').createIndex({ productId: 1, createdAt: -1 }, { name: 'idx_reviews_product_date' }),
      targetDb.collection('wishlists').createIndex({ userId: 1, productId: 1 }, { unique: true, name: 'idx_wishlists_user_product_unique' }),
      targetDb.collection('transactions').createIndex({ transactionId: 1 }, { unique: true, name: 'idx_txns_id_unique' }),
      targetDb.collection('transactions').createIndex({ orderId: 1 }, { name: 'idx_txns_order' }),
    ]);

  const results = await createAll(db);
  for (const r of results) {
    if (r.status === 'rejected' && (await switchToExistingMongoDbIfCaseMismatch(r.reason)) && mongoDb) {
      await createAll(mongoDb);
      break;
    }
  }
}

export async function ensureMongoConnected(): Promise<boolean> {
  if (mongoDb) return true;
  if (!isMongoConfigured()) {
    mongoLastStatus = 'not-configured';
    mongoLastReason = undefined;
    mongoLastLoggedReason = undefined;
    return false;
  }

  const uri = getCleanMongoUri();
  const uriFp = fingerprintUri(uri);
  const uriChanged = uriFp !== mongoLastUriFingerprint;
  const now = Date.now();
  const cooldownMs =
    mongoLastReason === 'auth-failed' ? AUTH_RETRY_COOLDOWN_MS : TRANSIENT_RETRY_COOLDOWN_MS;

  if (!uriChanged && mongoLastStatus === 'connection-failed' && now - mongoLastRetryAt < cooldownMs) {
    return false;
  }
  if (mongoConnectInFlight) {
    return mongoConnectInFlight;
  }

  mongoLastRetryAt = now;
  mongoLastUriFingerprint = uriFp;
  const dbName = getEffectiveMongoDbName(uri);

  mongoConnectInFlight = (async () => {
    try {
      client = new MongoClient(uri, {
        serverSelectionTimeoutMS: 7500,
        connectTimeoutMS: 7500,
        maxPoolSize: 5,
        minPoolSize: 1,
        maxIdleTimeMS: 30000,
      });
      await client.connect();
      const resolvedDbName = await resolveMongoDbName(client, dbName);
      mongoDb = client.db(resolvedDbName);
      activeEngine = 'mongodb';
      mongoLastStatus = 'connected';
      mongoLastReason = undefined;
      mongoLastHint = undefined;
      mongoLastLoggedReason = undefined;
      await ensureMongoIndexes(mongoDb);
      return true;
    } catch (err) {
      const reason = classifyMongoError(err);
      mongoLastStatus = 'connection-failed';
      mongoLastReason = reason;
      mongoLastHint = getMongoErrorCodeHint(err, uri);
      mongoDb = null;
      if (client) {
        await client.close().catch(() => {});
        client = null;
      }
      if (mongoLastLoggedReason !== reason || uriChanged) {
        mongoLastLoggedReason = reason;
        if (reason === 'auth-failed') {
          console.warn(
            'MongoDB authentication failed (auth-failed). Verify MONGODB_URI username/password and URL-encode special characters; using local JSON store until credentials are updated.'
          );
        } else {
          console.warn('MongoDB reconnect warning:', reason);
        }
      }
      return false;
    } finally {
      mongoConnectInFlight = null;
    }
  })();

  return mongoConnectInFlight;
}

function escapeRegexLiteral(val: string): string {
  return val.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function userRecordTimestamp(u: Pick<UserRecord, 'lastLoginAt' | 'createdAt'>): number {
  const ts = Date.parse(u.lastLoginAt || u.createdAt || '');
  return Number.isNaN(ts) ? 0 : ts;
}

function pickCanonicalUserRecord(candidates: UserRecord[]): UserRecord | null {
  if (candidates.length === 0) return null;
  let best = candidates[0];
  let bestScore = (best.isActive ? 4 : 0) + (hasValidPasswordHash(best.passwordHash) ? 2 : 0);
  let bestTs = userRecordTimestamp(best);

  for (let i = 1; i < candidates.length; i++) {
    const cur = candidates[i];
    const score = (cur.isActive ? 4 : 0) + (hasValidPasswordHash(cur.passwordHash) ? 2 : 0);
    const ts = userRecordTimestamp(cur);
    if (score > bestScore || (score === bestScore && ts >= bestTs)) {
      best = cur;
      bestScore = score;
      bestTs = ts;
    }
  }
  return best;
}

export async function findUserByEmailFromMongo(email: string): Promise<UserRecord | null> {
  const cleanEmail = email.trim().toLowerCase();
  if (!cleanEmail) return null;
  if (!mongoDb && isMongoConfigured()) {
    await ensureMongoConnected();
  }
  if (!mongoDb) return null;
  try {
    const col = mongoDb.collection<UserRecord>('users');
    let matches = await col.find({ email: cleanEmail } as never).toArray();
    if (matches.length === 0) {
      matches = await col
        .find({ email: { $regex: `^${escapeRegexLiteral(cleanEmail)}$`, $options: 'i' } } as never)
        .toArray();
    }
    const found = pickCanonicalUserRecord(matches);
    if (found) {
      const normalizedFound: UserRecord = { ...found, email: cleanEmail };
      const db = getDb();
      db.users = db.users.filter((u) => u._id !== normalizedFound._id && u.email.toLowerCase() !== cleanEmail);
      db.users.push(normalizedFound);
      return normalizedFound;
    }
    return null;
  } catch (err) {
    console.warn('MongoDB user lookup warning:', (err as Error).message);
    return null;
  }
}

export async function findUserByIdFromMongo(userId: string): Promise<UserRecord | null> {
  const cleanId = userId.trim();
  if (!cleanId) return null;
  if (!mongoDb && isMongoConfigured()) {
    await ensureMongoConnected();
  }
  if (!mongoDb) return null;
  try {
    const found = await mongoDb.collection<UserRecord>('users').findOne({ _id: cleanId } as never);
    if (found) {
      const db = getDb();
      const idx = db.users.findIndex((u) => u._id === found._id);
      if (idx >= 0) db.users[idx] = found;
      else db.users.push(found);
      return found;
    }
    return null;
  } catch (err) {
    console.warn('MongoDB user lookup by id warning:', (err as Error).message);
    return null;
  }
}

export async function connectMongoAndLoad(
  seedFactory: () => DatabaseSchema
): Promise<DatabaseSchema | null> {
  const uri = getCleanMongoUri();
  if (!uri || !/^mongodb(\+srv)?:\/\//i.test(uri)) {
    mongoLastStatus = 'not-configured';
    return null;
  }

  const dbName = getEffectiveMongoDbName(uri);
  client = new MongoClient(uri, {
    serverSelectionTimeoutMS: 7500,
    connectTimeoutMS: 7500,
    maxPoolSize: 5,
    minPoolSize: 1,
    maxIdleTimeMS: 30000,
  });
  await client.connect();
  const resolvedDbName = await resolveMongoDbName(client, dbName);
  mongoDb = client.db(resolvedDbName);
  mongoLastStatus = 'connected';
  mongoLastReason = undefined;
  mongoLastHint = undefined;
  await ensureMongoIndexes(mongoDb);

  const productsCol = mongoDb.collection('products');
  const existingCount = await productsCol.countDocuments();

  if (existingCount === 0) {
    const seed = seedFactory();
    await syncAllCollectionsToMongo(seed);
    return seed;
  }

  const [users, stores, products, cartDocs, orders, transactions, coupons, reviews, wishlists] =
    await Promise.all([
      mongoDb.collection('users').find({}).toArray(),
      mongoDb.collection('stores').find({}).toArray(),
      mongoDb.collection('products').find({}).toArray(),
      mongoDb.collection<CartDoc>('carts').find({}).toArray(),
      mongoDb.collection('orders').find({}).toArray(),
      mongoDb.collection('transactions').find({}).toArray(),
      mongoDb.collection('coupons').find({}).toArray(),
      mongoDb.collection('reviews').find({}).toArray(),
      mongoDb.collection('wishlists').find({}).toArray(),
    ]);

  const carts: Record<string, CartItem[]> = {};
  for (const doc of cartDocs) {
    carts[doc._id] = doc.items || [];
  }

  return {
    users: users as unknown as DatabaseSchema['users'],
    stores: stores as unknown as DatabaseSchema['stores'],
    products: products as unknown as DatabaseSchema['products'],
    carts,
    orders: orders as unknown as DatabaseSchema['orders'],
    transactions: transactions as unknown as DatabaseSchema['transactions'],
    coupons: coupons as unknown as DatabaseSchema['coupons'],
    reviews: reviews as unknown as DatabaseSchema['reviews'],
    wishlists: wishlists.map(({ _id: _ignored, ...rest }) => rest) as unknown as DatabaseSchema['wishlists'],
  };
}

async function replaceCollection<T extends { _id: string }>(
  db: Db,
  name: string,
  records: T[]
): Promise<void> {
  const col = db.collection<T>(name);
  const ids = records.map((r) => r._id);
  if (ids.length === 0) {
    await col.deleteMany({});
    return;
  }
  await col.deleteMany({ _id: { $nin: ids } } as never);
  const ops: AnyBulkWriteOperation<T>[] = records.map((doc) => ({
    replaceOne: {
      filter: { _id: doc._id } as never,
      replacement: doc,
      upsert: true,
    },
  }));
  await col.bulkWrite(ops, { ordered: false });
}

export async function syncAllCollectionsToMongo(schema: DatabaseSchema): Promise<void> {
  if (!mongoDb) return;
  const runSync = async (db: Db) => {
    const cartDocs: CartDoc[] = Object.entries(schema.carts).map(([userId, items]) => ({
      _id: userId,
      items,
    }));

    await Promise.all([
      replaceCollection(db, 'users', schema.users),
      replaceCollection(db, 'stores', schema.stores),
      replaceCollection(db, 'products', schema.products),
      replaceCollection(db, 'carts', cartDocs),
      replaceCollection(db, 'orders', schema.orders),
      replaceCollection(db, 'transactions', schema.transactions),
      replaceCollection(db, 'coupons', schema.coupons),
      replaceCollection(db, 'reviews', schema.reviews),
      (async () => {
        const col = db.collection('wishlists');
        await col.deleteMany({});
        if (schema.wishlists.length > 0) {
          await col.insertMany(schema.wishlists.map((w) => ({ ...w })));
        }
      })(),
    ]);
  };

  try {
    await runSync(mongoDb);
  } catch (err) {
    if ((await switchToExistingMongoDbIfCaseMismatch(err)) && mongoDb) {
      await ensureMongoIndexes(mongoDb);
      await runSync(mongoDb);
      return;
    }
    throw err;
  }
}

export async function aggregateAdminOverviewMongo(): Promise<{
  totalCustomers: number;
  totalStoreManagers: number;
  totalStores: number;
  totalProducts: number;
  totalOrders: number;
  pendingOrders: number;
  deliveredOrders: number;
  totalRevenue: number;
} | null> {
  if (!mongoDb) return null;
  const [userGroups, storeCount, productCount, orderGroups, revenueGroups] = await Promise.all([
    mongoDb
      .collection('users')
      .aggregate<{ _id: string; count: number }>([
        { $group: { _id: '$role', count: { $sum: 1 } } },
      ])
      .toArray(),
    mongoDb.collection('stores').countDocuments(),
    mongoDb.collection('products').countDocuments(),
    mongoDb
      .collection('orders')
      .aggregate<{ _id: string; count: number }>([
        { $group: { _id: '$orderStatus', count: { $sum: 1 } } },
      ])
      .toArray(),
    mongoDb
      .collection('transactions')
      .aggregate<{ _id: null; total: number }>([
        { $match: { paymentStatus: 'Paid' } },
        { $group: { _id: null, total: { $sum: '$amount' } } },
      ])
      .toArray(),
  ]);

  const userMap = new Map(userGroups.map((g) => [g._id, g.count]));
  const orderMap = new Map(orderGroups.map((g) => [g._id, g.count]));
  const totalOrders = orderGroups.reduce((sum, g) => sum + g.count, 0);
  const totalRevenue = Math.round((revenueGroups[0]?.total ?? 0) * 100) / 100;

  return {
    totalCustomers: userMap.get('customer') ?? 0,
    totalStoreManagers: userMap.get('manager') ?? 0,
    totalStores: storeCount,
    totalProducts: productCount,
    totalOrders,
    pendingOrders: orderMap.get('Pending') ?? 0,
    deliveredOrders: orderMap.get('Delivered') ?? 0,
    totalRevenue,
  };
}

export async function aggregateManagerOverviewMongo(storeId: string): Promise<{
  totalProducts: number;
  availableProducts: number;
  lowStockProducts: number;
  outOfStockProducts: number;
  totalOrders: number;
  pendingOrders: number;
  completedOrders: number;
  totalSales: number;
} | null> {
  if (!mongoDb) return null;
  const [invStats, orderStats] = await Promise.all([
    mongoDb
      .collection('products')
      .aggregate<{
        _id: null;
        total: number;
        available: number;
        lowStock: number;
        outOfStock: number;
      }>([
        { $match: { storeId } },
        {
          $group: {
            _id: null,
            total: { $sum: 1 },
            available: { $sum: { $cond: [{ $gt: ['$stock', 0] }, 1, 0] } },
            lowStock: {
              $sum: {
                $cond: [{ $and: [{ $gt: ['$stock', 0] }, { $lte: ['$stock', 8] }] }, 1, 0],
              },
            },
            outOfStock: { $sum: { $cond: [{ $lte: ['$stock', 0] }, 1, 0] } },
          },
        },
      ])
      .toArray(),
    mongoDb
      .collection('orders')
      .aggregate<{
        _id: null;
        total: number;
        pending: number;
        completed: number;
        sales: number;
      }>([
        { $match: { storeId } },
        {
          $group: {
            _id: null,
            total: { $sum: 1 },
            pending: { $sum: { $cond: [{ $eq: ['$orderStatus', 'Pending'] }, 1, 0] } },
            completed: { $sum: { $cond: [{ $eq: ['$orderStatus', 'Delivered'] }, 1, 0] } },
            sales: {
              $sum: {
                $cond: [
                  {
                    $and: [
                      { $ne: ['$orderStatus', 'Cancelled'] },
                      {
                        $or: [
                          { $eq: ['$paymentStatus', 'Paid'] },
                          { $eq: ['$orderStatus', 'Delivered'] },
                        ],
                      },
                    ],
                  },
                  '$totalAmount',
                  0,
                ],
              },
            },
          },
        },
      ])
      .toArray(),
  ]);

  const inv = invStats[0];
  const ord = orderStats[0];
  return {
    totalProducts: inv?.total ?? 0,
    availableProducts: inv?.available ?? 0,
    lowStockProducts: inv?.lowStock ?? 0,
    outOfStockProducts: inv?.outOfStock ?? 0,
    totalOrders: ord?.total ?? 0,
    pendingOrders: ord?.pending ?? 0,
    completedOrders: ord?.completed ?? 0,
    totalSales: Math.round((ord?.sales ?? 0) * 100) / 100,
  };
}

export async function aggregateCustomerOverviewMongo(customerId: string): Promise<{
  totalOrders: number;
  pendingOrders: number;
  completedOrders: number;
  cancelledOrders: number;
  totalSpent: number;
} | null> {
  if (!mongoDb) return null;
  const stats = await mongoDb
    .collection('orders')
    .aggregate<{
      _id: null;
      total: number;
      pending: number;
      completed: number;
      cancelled: number;
      spent: number;
    }>([
      { $match: { customerId } },
      {
        $group: {
          _id: null,
          total: { $sum: 1 },
          pending: {
            $sum: {
              $cond: [
                {
                  $in: [
                    '$orderStatus',
                    ['Pending', 'Confirmed', 'Processing', 'Ready for Delivery', 'Out for Delivery'],
                  ],
                },
                1,
                0,
              ],
            },
          },
          completed: { $sum: { $cond: [{ $eq: ['$orderStatus', 'Delivered'] }, 1, 0] } },
          cancelled: { $sum: { $cond: [{ $eq: ['$orderStatus', 'Cancelled'] }, 1, 0] } },
          spent: {
            $sum: {
              $cond: [{ $ne: ['$orderStatus', 'Cancelled'] }, '$totalAmount', 0],
            },
          },
        },
      },
    ])
    .toArray();

  const row = stats[0];
  return {
    totalOrders: row?.total ?? 0,
    pendingOrders: row?.pending ?? 0,
    completedOrders: row?.completed ?? 0,
    cancelledOrders: row?.cancelled ?? 0,
    totalSpent: Math.round((row?.spent ?? 0) * 100) / 100,
  };
}

export interface MongoSyncTargets {
  user?: UserRecord;
  store?: StoreRecord;
  cartUserId?: string;
  wishlistUserId?: string;
  product?: ProductRecord;
  deleteProductId?: string;
  products?: ProductRecord[];
  orders?: OrderRecord[];
  transactions?: TransactionRecord[];
  coupon?: CouponRecord;
  review?: ReviewRecord;
}

export async function upsertAuthRecordsToMongo(
  targets: MongoSyncTargets,
  schema?: DatabaseSchema
): Promise<void> {
  if (!mongoDb) return;
  const runUpsert = async (db: Db) => {
    const tasks: Promise<unknown>[] = [];
    if (targets.store) {
      tasks.push(
        db.collection<StoreRecord>('stores').replaceOne(
          { _id: targets.store._id } as never,
          targets.store,
          { upsert: true }
        )
      );
    }
    if (targets.user) {
      const cleanEmail = targets.user.email.trim().toLowerCase();
      const userDoc: UserRecord = { ...targets.user, email: cleanEmail };
      tasks.push(
        (async () => {
          const usersCol = db.collection<UserRecord>('users');
          await usersCol.replaceOne({ _id: userDoc._id } as never, userDoc, { upsert: true });
          await usersCol.deleteMany({
            _id: { $ne: userDoc._id },
            email: { $regex: `^${escapeRegexLiteral(cleanEmail)}$`, $options: 'i' },
          } as never);
        })()
      );
    }
    if (targets.product) {
      tasks.push(
        db.collection<ProductRecord>('products').replaceOne(
          { _id: targets.product._id } as never,
          targets.product,
          { upsert: true }
        )
      );
    }
    if (targets.deleteProductId) {
      tasks.push(
        db.collection<ProductRecord>('products').deleteOne({ _id: targets.deleteProductId } as never)
      );
    }
    if (targets.products && targets.products.length > 0) {
      for (const prod of targets.products) {
        tasks.push(
          db.collection<ProductRecord>('products').replaceOne(
            { _id: prod._id } as never,
            prod,
            { upsert: true }
          )
        );
      }
    }
    if (targets.orders && targets.orders.length > 0) {
      for (const ord of targets.orders) {
        tasks.push(
          db.collection<OrderRecord>('orders').replaceOne(
            { _id: ord._id } as never,
            ord,
            { upsert: true }
          )
        );
      }
    }
    if (targets.transactions && targets.transactions.length > 0) {
      for (const txn of targets.transactions) {
        tasks.push(
          db.collection<TransactionRecord>('transactions').replaceOne(
            { _id: txn._id } as never,
            txn,
            { upsert: true }
          )
        );
      }
    }
    if (targets.coupon) {
      tasks.push(
        db.collection<CouponRecord>('coupons').replaceOne(
          { _id: targets.coupon._id } as never,
          targets.coupon,
          { upsert: true }
        )
      );
    }
    if (targets.review) {
      tasks.push(
        db.collection<ReviewRecord>('reviews').replaceOne(
          { _id: targets.review._id } as never,
          targets.review,
          { upsert: true }
        )
      );
    }
    if (targets.cartUserId && schema) {
      const uid = targets.cartUserId;
      tasks.push(
        db.collection<CartDoc>('carts').replaceOne(
          { _id: uid } as never,
          { _id: uid, items: schema.carts[uid] ?? [] } as never,
          { upsert: true }
        )
      );
    }
    if (targets.wishlistUserId && schema) {
      const uid = targets.wishlistUserId;
      const userItems = schema.wishlists.filter((w) => w.userId === uid);
      tasks.push(
        (async () => {
          const col = db.collection('wishlists');
          await col.deleteMany({ userId: uid });
          if (userItems.length > 0) {
            await col.insertMany(userItems.map((w) => ({ ...w })));
          }
        })()
      );
    }
    await Promise.all(tasks);
  };

  try {
    await runUpsert(mongoDb);
  } catch (err) {
    if ((await switchToExistingMongoDbIfCaseMismatch(err)) && mongoDb) {
      await ensureMongoIndexes(mongoDb);
      await runUpsert(mongoDb);
      return;
    }
    throw err;
  }
}

function hasGranularMongoTargets(targets?: MongoSyncTargets): boolean {
  if (!targets) return false;
  return Boolean(
    targets.user ||
      targets.store ||
      targets.cartUserId ||
      targets.wishlistUserId ||
      targets.product ||
      targets.deleteProductId ||
      (targets.products && targets.products.length > 0) ||
      (targets.orders && targets.orders.length > 0) ||
      (targets.transactions && targets.transactions.length > 0) ||
      targets.coupon ||
      targets.review
  );
}

let mongoCacheSyncAt = 0;
let mongoCacheSyncInFlight: Promise<void> | null = null;
const MONGO_CACHE_TTL_MS = 1500;

export async function refreshMongoCacheIfStale(force = false): Promise<void> {
  if (!mongoDb && isMongoConfigured()) {
    const reconnected = await ensureMongoConnected();
    if (!reconnected) return;
    force = true;
  }
  if (!mongoDb || activeEngine !== 'mongodb') return;
  const now = Date.now();
  if (!force && now - mongoCacheSyncAt < MONGO_CACHE_TTL_MS) return;
  if (mongoCacheSyncInFlight) return mongoCacheSyncInFlight;

  mongoCacheSyncInFlight = (async () => {
    try {
      const [users, stores, products, orders, transactions, coupons, reviews, wishlists, cartDocs] =
        await Promise.all([
          mongoDb!.collection('users').find({}).toArray(),
          mongoDb!.collection('stores').find({}).toArray(),
          mongoDb!.collection('products').find({}).toArray(),
          mongoDb!.collection('orders').find({}).toArray(),
          mongoDb!.collection('transactions').find({}).toArray(),
          mongoDb!.collection('coupons').find({}).toArray(),
          mongoDb!.collection('reviews').find({}).toArray(),
          mongoDb!.collection('wishlists').find({}).toArray(),
          mongoDb!.collection<CartDoc>('carts').find({}).toArray(),
        ]);

      const current = getDb();
      if (users.length > 0) {
        const byEmail = new Map<string, UserRecord[]>();
        for (const rawUser of users as unknown as UserRecord[]) {
          const emailKey = String(rawUser.email || '').trim().toLowerCase();
          if (!emailKey) continue;
          const bucket = byEmail.get(emailKey);
          if (bucket) bucket.push(rawUser);
          else byEmail.set(emailKey, [rawUser]);
        }
        const mergedUsers: UserRecord[] = [];
        for (const bucket of byEmail.values()) {
          const best = pickCanonicalUserRecord(bucket);
          if (best) mergedUsers.push(best);
        }
        if (mergedUsers.length > 0) current.users = mergedUsers;
      }
      if (stores.length > 0) current.stores = stores as unknown as StoreRecord[];
      if (products.length > 0) current.products = products as unknown as ProductRecord[];
      current.orders = orders as unknown as OrderRecord[];
      current.transactions = transactions as unknown as TransactionRecord[];
      if (coupons.length > 0) current.coupons = coupons as unknown as CouponRecord[];
      current.reviews = reviews as unknown as ReviewRecord[];
      current.wishlists = wishlists.map(({ _id: _ignored, ...rest }) => rest) as unknown as WishlistItem[];
      const carts: Record<string, CartItem[]> = {};
      for (const doc of cartDocs) carts[doc._id] = doc.items || [];
      current.carts = carts;
      catalogRevision += 1;
      mongoCacheSyncAt = Date.now();
    } catch {
      // Non-fatal; serve cached snapshot
    } finally {
      mongoCacheSyncInFlight = null;
    }
  })();

  return mongoCacheSyncInFlight;
}

export async function saveDbAndSync(
  db: DatabaseSchema,
  targets?: MongoSyncTargets
): Promise<void> {
  if (!mongoDb && isMongoConfigured()) {
    await ensureMongoConnected();
  }
  if (mongoDb) {
    activeEngine = 'mongodb';
    if (hasGranularMongoTargets(targets)) {
      await upsertAuthRecordsToMongo(targets!, db);
    } else {
      await syncAllCollectionsToMongo(db);
    }
    mongoCacheSyncAt = Date.now();
  } else if (process.env.NODE_ENV === 'production') {
    console.warn('WARNING: Running in production without connected MongoDB — data is using local JSON fallback.');
  }

  dbCache = db;
  catalogRevision += 1;
  persistLocalJson(db);
}

export function queueMongoSync(schema: DatabaseSchema): void {
  if (!mongoDb) {
    if (process.env.NODE_ENV === 'production') {
      console.warn('WARNING: Running in production without MONGODB_URI — data is using local JSON fallback.');
    }
    return;
  }
  const snapshot = structuredClone(schema);
  syncQueue = syncQueue
    .then(() => syncAllCollectionsToMongo(snapshot))
    .catch((err) => {
      console.warn('MongoDB background sync warning:', (err as Error).message);
    });
}

export interface DatabaseSchema {
  users: UserRecord[];
  stores: StoreRecord[];
  products: ProductRecord[];
  carts: Record<string, CartItem[]>;
  orders: OrderRecord[];
  transactions: TransactionRecord[];
  coupons: CouponRecord[];
  reviews: ReviewRecord[];
  wishlists: WishlistItem[];
  notifications?: Record<string, NotificationRecord[]>;
}

const DATA_DIR = process.env.VERCEL
  ? path.join(os.tmpdir(), 'greenbasket-data')
  : path.resolve(process.cwd(), 'backend', 'data');
const DATA_FILE = path.join(DATA_DIR, 'greenbasket.json');

const LEGACY_SVG_UPGRADES: Record<string, string> = {
  '/products/valencia-oranges.svg': '/src/assets/images/product_valencia_oranges_1797537708005.jpg',
  '/products/coffee-beans.svg': '/src/assets/images/product_coffee_beans_1797537707512.jpg',
  '/products/greek-yogurt.svg': '/src/assets/images/product_greek_yogurt_1797537710835.jpg',
  '/products/basmati-rice.svg': '/src/assets/images/product_basmati_rice_1797537709018.jpg',
  '/products/fresh-berries.svg': '/src/assets/images/product_fresh_berries_1797537709848.jpg',
  '/products/salmon-fillet.svg': '/src/assets/images/product_salmon_fillet_1797537710285.jpg',
};

function daysAgoIso(days: number): string {
  const d = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  return d.toISOString();
}

function hashSeedPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

interface EnvStoreManagerSeed {
  _id: string;
  name: string;
  email: string;
  password: string;
  storeId: string;
  storeName: string;
}

function getConfiguredStoreManagers(): EnvStoreManagerSeed[] {
  const specs: Array<{
    id: string;
    name: string;
    emailEnv: string;
    passEnv: string;
    storeId: string;
    storeName: string;
  }> = [
    {
      id: 'user_store_meadowbrook',
      name: 'Meadowbrook Farm Manager',
      emailEnv: 'STORE_MEADOWBROOK_EMAIL',
      passEnv: 'STORE_MEADOWBROOK_PASSWORD',
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
    },
    {
      id: 'user_store_valley',
      name: 'Valley Creamery Manager',
      emailEnv: 'STORE_VALLEY_EMAIL',
      passEnv: 'STORE_VALLEY_PASSWORD',
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
    },
    {
      id: 'user_store_harbor',
      name: 'Harbor Pantry Manager',
      emailEnv: 'STORE_HARBOR_EMAIL',
      passEnv: 'STORE_HARBOR_PASSWORD',
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
    },
    {
      id: 'user_store_cedar',
      name: 'Cedar Grove Manager',
      emailEnv: 'STORE_CEDAR_EMAIL',
      passEnv: 'STORE_CEDAR_PASSWORD',
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
    },
  ];

  const list: EnvStoreManagerSeed[] = [];
  for (const s of specs) {
    const email = process.env[s.emailEnv]?.trim().toLowerCase() || '';
    const password = process.env[s.passEnv]?.trim() || '';
    if (!email || !password) continue;
    list.push({
      _id: s.id,
      name: s.name,
      email,
      password,
      storeId: s.storeId,
      storeName: s.storeName,
    });
  }
  return list;
}

function createConfiguredStoreManagerUsers(nowIso: string): UserRecord[] {
  return getConfiguredStoreManagers().map((mgr) => ({
    _id: mgr._id,
    name: mgr.name,
    email: mgr.email,
    passwordHash: hashSeedPassword(mgr.password),
    photoUrl: '',
    role: 'manager',
    storeId: mgr.storeId,
    storeName: mgr.storeName,
    isActive: true,
    createdAt: nowIso,
    lastLoginAt: nowIso,
  }));
}

export function createInitialSeed(): DatabaseSchema {
  const nowIso = new Date().toISOString();
  const stores: StoreRecord[] = [
    {
      _id: 'store_meadowbrook',
      name: 'Meadowbrook Farm',
      slug: 'meadowbrook-farm',
      neighborhood: 'North Valley Growers',
      description:
        'Certified organic produce, crisp greens, and orchard harvests delivered within hours of picking.',
      deliveryEta: '30–45 min',
      rating: 4.9,
      managerId: '',
      coverPhotoUrl: '/src/assets/images/hero_fresh_harvest_1797496521078.jpg',
      isActive: true,
    },
    {
      _id: 'store_valley',
      name: 'Valley Creamery & Bakery',
      slug: 'valley-creamery-bakery',
      neighborhood: 'Old Mill District',
      description:
        'Pasture-raised glass-bottle dairy, hearth-baked sourdough loaves, and cultured farmstead butter.',
      deliveryEta: '35–50 min',
      rating: 4.8,
      managerId: '',
      coverPhotoUrl: '/src/assets/images/hero_dairy_bakery_1797496520812.jpg',
      isActive: true,
    },
    {
      _id: 'store_harbor',
      name: 'Harbor Pantry & Organics',
      slug: 'harbor-pantry-organics',
      neighborhood: 'Harborfront Market',
      description:
        'Cold-pressed olive oils, raw wildflower honey, single-origin roasts, and coastal seafood.',
      deliveryEta: '40–55 min',
      rating: 4.85,
      managerId: '',
      coverPhotoUrl: '/src/assets/images/hero_pantry_express_1797496520263.jpg',
      isActive: true,
    },
    {
      _id: 'store_cedar',
      name: 'Cedar Grove Roasters & Market',
      slug: 'cedar-grove-roasters',
      neighborhood: 'Eastside Conservatory',
      description:
        'Small-batch matcha, cold-pressed juices, artisan dark chocolate, roasted nuts, and breakfast pantry goods.',
      deliveryEta: '25–40 min',
      rating: 4.92,
      managerId: '',
      coverPhotoUrl: '/src/assets/images/product_cold_pressed_juice_1797921301603.jpg',
      isActive: true,
    },
  ];

  const users: UserRecord[] = createConfiguredStoreManagerUsers(nowIso);

  const products: ProductRecord[] = [
    {
      _id: 'prod_avocados',
      sku: 'GB-PRD-101',
      name: 'Organic Hass Avocados & Vine Tomatoes',
      category: 'Fresh Produce',
      description:
        'Creamy ripe Hass avocados paired with sweet sun-ripened cherry tomatoes on the vine and tender baby spinach leaves, harvested at dawn and packed in breathable trays.',
      unit: '1 kg pack',
      regularPrice: 8.5,
      discountedPrice: 6.75,
      stock: 34,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_organic_produce_1797496521435.jpg',
      isFeatured: false,
      origin: 'North Valley Certified Organic Plots',
      shelfLife: '4–6 days fresh',
      storageTip: 'Keep avocados at room temperature to ripen; refrigerate tomatoes & greens at 4°C.',
      nutritionHighlights: ['Heart-healthy oleic fats', 'High dietary fiber & potassium', 'Zero synthetic pesticides'],
      createdAt: daysAgoIso(18),
    },
    {
      _id: 'prod_milk',
      sku: 'GB-DRY-102',
      name: 'Farmstead Whole Milk & Pasture Eggs',
      category: 'Dairy & Eggs',
      description:
        'Non-homogenized grass-fed whole milk bottled in reusable thick glass alongside half a dozen speckled pasture-raised brown eggs from heritage hens.',
      unit: '1 L + 6 pcs',
      regularPrice: 9.8,
      discountedPrice: 7.9,
      stock: 22,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/product_artisan_dairy_1797496521754.jpg',
      isFeatured: false,
      origin: 'Old Mill Pasture Herd, Lot 14',
      shelfLife: '7 days refrigerated',
      storageTip: 'Store continuously between 2°C and 4°C in main fridge shelf.',
      nutritionHighlights: ['100% grass-fed A2 dairy', '8g complete protein per serving', 'Natural Vitamin D & Omega-3'],
      createdAt: daysAgoIso(17),
    },
    {
      _id: 'prod_sourdough',
      sku: 'GB-BAK-103',
      name: 'Country Sourdough Boule & Wildflower Honey',
      category: 'Artisan Bakery',
      description:
        'Slow-fermented 36-hour stone-milled country sourdough with a blistered golden crust, paired with a jar of raw unfiltered wildflower honey and olive oil.',
      unit: '750 g loaf',
      regularPrice: 12.0,
      discountedPrice: 9.6,
      stock: 16,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/product_bakery_pantry_1797496518272.jpg',
      isFeatured: false,
      origin: 'Old Mill Hearth Bakery',
      shelfLife: '4 days counter / 60 days frozen',
      storageTip: 'Wrap in breathable linen or paper bag at room temperature.',
      nutritionHighlights: ['Naturally leavened wild starter', 'Unbleached organic wheat', 'Raw enzyme-rich honey'],
      createdAt: daysAgoIso(16),
    },
    {
      _id: 'prod_oranges',
      sku: 'GB-PRD-104',
      name: 'Sun-Ripened Valencia Oranges',
      category: 'Fresh Produce',
      description:
        'Sweet, thin-skinned Valencia oranges hand-picked with fresh foliage, bursting with bright aromatic juice ideal for morning pressing or citrus salads.',
      unit: '2 kg bag',
      regularPrice: 6.4,
      discountedPrice: 4.95,
      stock: 42,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_valencia_oranges_1797537708005.jpg',
      isFeatured: false,
      origin: 'Suncrest Citrus Grove',
      shelfLife: '10–14 days chilled',
      storageTip: 'Store cool in fridge crisper for maximum juiciness.',
      nutritionHighlights: ['130% daily Vitamin C per orange', 'Naturally sweet, zero wax coating', 'Rich in antioxidants'],
      createdAt: daysAgoIso(15),
    },
    {
      _id: 'prod_coffee',
      sku: 'GB-BEV-105',
      name: 'Single-Origin Highland Coffee Beans',
      category: 'Beverages',
      description:
        'Small-batch medium roast Huehuetenango Arabica beans roasted weekly with balanced tasting notes of toasted almond, dark cocoa, and bergamot.',
      unit: '340 g bag',
      regularPrice: 15.5,
      discountedPrice: 12.9,
      stock: 19,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/product_coffee_beans_1797537707512.jpg',
      isFeatured: true,
      origin: 'Huehuetenango Highlands, 1,750m',
      shelfLife: '6 months sealed',
      storageTip: 'Keep in airtight valve pouch away from direct heat and sunlight.',
      nutritionHighlights: ['100% shade-grown Arabica', 'Roasted in small 12 kg batches', 'Fair-trade grower direct'],
      createdAt: daysAgoIso(14),
    },
    {
      _id: 'prod_yogurt',
      sku: 'GB-DRY-106',
      name: 'Greek Strained Meadow Yogurt',
      category: 'Dairy & Eggs',
      description:
        'Thick, velvety probiotic-rich strained Greek yogurt crafted in small batches from grass-fed milk—delicious topped with wild honey and toasted oats.',
      unit: '500 g tub',
      regularPrice: 5.9,
      discountedPrice: null,
      stock: 7,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/product_greek_yogurt_1797537710835.jpg',
      isFeatured: true,
      origin: 'Valley Creamery Cultured Kitchen',
      shelfLife: '10 days refrigerated',
      storageTip: 'Keep chilled at 3°C; stir naturally separated whey before serving.',
      nutritionHighlights: ['17g protein per cup', '5 live active probiotic cultures', 'Zero added gums or thickeners'],
      createdAt: daysAgoIso(13),
    },
    {
      _id: 'prod_rice',
      sku: 'GB-PNT-107',
      name: 'Aged Himalayan Basmati Rice',
      category: 'Pantry Staples',
      description:
        'Aromatic extra-long grain basmati aged 18 months in breathable burlap sacks so every steamed grain elongates cleanly with delicate floral fragrance.',
      unit: '2 kg sack',
      regularPrice: 11.2,
      discountedPrice: 8.95,
      stock: 29,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/product_basmati_rice_1797537709018.jpg',
      isFeatured: false,
      origin: 'Himalayan Foothill Paddies',
      shelfLife: '18 months dry pantry',
      storageTip: 'Transfer to a sealed glass canister in a cool, dry cupboard.',
      nutritionHighlights: ['18-month aged aroma', 'Low-to-medium glycemic index', 'Naturally gluten-free'],
      createdAt: daysAgoIso(12),
    },
    {
      _id: 'prod_berries',
      sku: 'GB-PRD-108',
      name: 'Seasonal Strawberry & Blueberry Punnet',
      category: 'Fresh Produce',
      description:
        'Hand-picked sweet strawberries and crisp antioxidant-rich blueberries harvested at sunrise and packed in vented kraft market punnets.',
      unit: '400 g punnet',
      regularPrice: 7.2,
      discountedPrice: 5.5,
      stock: 15,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_fresh_berries_1797537709848.jpg',
      isFeatured: false,
      origin: 'Meadowbrook Berry Terraces',
      shelfLife: '3–4 days chilled',
      storageTip: 'Rinse gently just prior to eating; keep dry in fridge crisper.',
      nutritionHighlights: ['Rich in anthocyanins & polyphenols', 'Vine-ripened natural sweetness', 'Plastic-free kraft punnet'],
      createdAt: daysAgoIso(11),
    },
    {
      _id: 'prod_salmon',
      sku: 'GB-SEA-109',
      name: 'Wild-Caught Pacific Salmon Fillet',
      category: 'Seafood & Protein',
      description:
        'Sustainably line-caught skin-on Pacific salmon fillets with vibrant marbling, pin-boned and packed on food-grade parchment over chilled ice.',
      unit: '500 g pack',
      regularPrice: 18.5,
      discountedPrice: null,
      stock: 14,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/product_salmon_fillet_1797537710285.jpg',
      isFeatured: true,
      origin: 'Cold-Water Pacific Fishery',
      shelfLife: '2 days chilled / 90 days frozen',
      storageTip: 'Store on coldest fridge shelf (0–2°C) and cook within 48 hours.',
      nutritionHighlights: ['High marine Omega-3 EPA & DHA', '38g lean protein per fillet', 'Zero antibiotics or dyes'],
      createdAt: daysAgoIso(10),
    },
    {
      _id: 'prod_kale_bundle',
      sku: 'GB-PRD-110',
      name: 'Curly Kale & Herb Harvest Crate',
      category: 'Fresh Produce',
      description:
        'Crisp organic lacinato kale, sweet basil, flat-leaf parsley, heirloom tomatoes, and orchard citrus bundled fresh from the morning harvest.',
      unit: '1.5 kg box',
      regularPrice: 13.5,
      discountedPrice: 10.9,
      stock: 18,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/hero_fresh_harvest_1797496521078.jpg',
      isFeatured: false,
      origin: 'Meadowbrook Valley Field 7',
      shelfLife: '5–7 days chilled',
      storageTip: 'Keep herbs upright in damp paper towel inside crisper drawer.',
      nutritionHighlights: ['Rich in Vitamin K, A & Folate', 'Morning-cut field freshness', 'Zero chemical wash'],
      createdAt: daysAgoIso(9),
    },
    {
      _id: 'prod_cheddar',
      sku: 'GB-DRY-111',
      name: 'Cave-Aged Farmhouse Cheddar',
      category: 'Dairy & Eggs',
      description:
        'Sharp, crumbly 14-month cave-aged clothbound cheddar cut fresh to order from small grass-fed family herds in the Old Mill district.',
      unit: '300 g wedge',
      regularPrice: 9.4,
      discountedPrice: null,
      stock: 11,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/hero_dairy_bakery_1797496520812.jpg',
      isFeatured: true,
      origin: 'Valley Aging Cellar #3',
      shelfLife: '21 days wrapped',
      storageTip: 'Wrap in wax paper and bring to room temperature 20 min before serving.',
      nutritionHighlights: ['14-month cellar maturation', 'Natural calcium crystals', 'Traditional vegetarian rennet'],
      createdAt: daysAgoIso(8),
    },
    {
      _id: 'prod_olive_crate',
      sku: 'GB-PNT-112',
      name: 'Cold-Pressed Olive Oil & Pantry Crate',
      category: 'Pantry Staples',
      description:
        'First-press organic extra virgin olive oil paired with crisp orchard apples, Hass avocados, coffee roast, and fresh rosemary sprigs.',
      unit: '500 ml + crate',
      regularPrice: 24.0,
      discountedPrice: 19.5,
      stock: 12,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/hero_pantry_express_1797496520263.jpg',
      isFeatured: false,
      origin: 'Harborfront Artisan Cooperative',
      shelfLife: '12 months oil / 5 days fresh produce',
      storageTip: 'Keep olive oil in dark cool pantry; refrigerate fresh produce.',
      nutritionHighlights: ['Cold-extracted < 0.2% acidity', 'High polyphenol antioxidant profile', 'Curated weekly kitchen bundle'],
      createdAt: daysAgoIso(7),
    },
    {
      _id: 'prod_wildflower_honey',
      sku: 'GB-PNT-113',
      name: 'Raw Wildflower Comb Honey Jar',
      category: 'Pantry Staples',
      description:
        'Unfiltered golden wildflower honey harvested from meadow hives, cold-strained to retain natural pollen, enzymes, and floral sweetness.',
      unit: '450 g jar',
      regularPrice: 13.5,
      discountedPrice: 10.9,
      stock: 26,
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
      imageUrl: '/src/assets/images/product_wildflower_honey_1797921255761.jpg',
      isFeatured: true,
      origin: 'Cedar Meadow Apiary',
      shelfLife: '24 months sealed',
      storageTip: 'Keep tightly sealed at room temperature away from direct sunlight.',
      nutritionHighlights: ['100% raw & unheated', 'Rich in natural enzymes & pollen', 'Zero added syrups'],
      createdAt: daysAgoIso(6),
    },
    {
      _id: 'prod_roasted_nuts',
      sku: 'GB-SNK-114',
      name: 'Sea-Salt Roasted Artisan Nut Medley',
      category: 'Snacks & Nuts',
      description:
        'Crisp dry-roasted almonds, golden cashews, California walnuts, and emerald pistachios lightly tumbled with flaky Atlantic sea salt.',
      unit: '500 g pouch',
      regularPrice: 14.2,
      discountedPrice: 11.4,
      stock: 31,
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
      imageUrl: '/src/assets/images/product_roasted_nuts_1797921255808.jpg',
      isFeatured: false,
      origin: 'Cedar Grove Roastery',
      shelfLife: '6 months pantry',
      storageTip: 'Reseal tightly after opening to keep nuts crunchy.',
      nutritionHighlights: ['Plant protein & magnesium', 'Heart-healthy omega fats', 'Zero palm oil or sugar'],
      createdAt: daysAgoIso(6),
    },
    {
      _id: 'prod_ripe_mangoes',
      sku: 'GB-PRD-115',
      name: 'Golden Alphonso Ripe Mangoes',
      category: 'Fresh Produce',
      description:
        'Fragrant, sun-ripened Alphonso mangoes selected for creamy saffron flesh and honey-bright sweetness—perfect for smoothies or desserts.',
      unit: '1.2 kg box',
      regularPrice: 11.8,
      discountedPrice: 9.25,
      stock: 19,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_ripe_mangoes_1797921256386.jpg',
      isFeatured: true,
      origin: 'Suncrest Tropical Orchards',
      shelfLife: '4–5 days chilled once ripe',
      storageTip: 'Ripen at room temperature; chill before slicing.',
      nutritionHighlights: ['High Vitamin A & C', 'Natural dietary fiber', 'Hand-picked peak sweetness'],
      createdAt: daysAgoIso(5),
    },
    {
      _id: 'prod_artisan_pasta',
      sku: 'GB-PNT-116',
      name: 'Bronze-Cut Rigatoni & Tagliatelle Duo',
      category: 'Pantry Staples',
      description:
        'Slow-dried semolina pasta extruded through traditional bronze dies so every ridge holds tomato sauces, pesto, and olive oil beautifully.',
      unit: '2 × 500 g',
      regularPrice: 9.9,
      discountedPrice: null,
      stock: 38,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/product_artisan_pasta_1797921258495.jpg',
      isFeatured: false,
      origin: 'Harbor Mill Pasta Workshop',
      shelfLife: '18 months dry pantry',
      storageTip: 'Store in a cool dry cabinet inside original kraft pouch.',
      nutritionHighlights: ['100% organic durum semolina', 'Slow 24-hour air drying', 'Al dente in 9 minutes'],
      createdAt: daysAgoIso(5),
    },
    {
      _id: 'prod_green_tea',
      sku: 'GB-BEV-117',
      name: 'Ceremonial Organic Matcha Tin',
      category: 'Beverages',
      description:
        'First-harvest shade-grown stone-milled green tea powder with vivid emerald color, silky umami finish, and clean sustained energy.',
      unit: '60 g tin',
      regularPrice: 19.8,
      discountedPrice: 15.9,
      stock: 13,
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
      imageUrl: '/src/assets/images/product_green_tea_1797921257431.jpg',
      isFeatured: true,
      origin: 'Uji Partner Shade Gardens',
      shelfLife: '12 months sealed',
      storageTip: 'Keep refrigerated after opening to preserve vibrant color.',
      nutritionHighlights: ['High L-theanine calm focus', 'Rich EGCG antioxidants', '100% organic first harvest'],
      createdAt: daysAgoIso(4),
    },
    {
      _id: 'prod_dark_chocolate',
      sku: 'GB-SNK-118',
      name: '70% Sea-Salt & Cacao Nib Dark Bar',
      category: 'Snacks & Nuts',
      description:
        'Single-origin bean-to-bar dark chocolate studded with crunchy roasted cacao nibs and flaky mineral sea salt crystals.',
      unit: '2 × 100 g',
      regularPrice: 10.5,
      discountedPrice: 8.2,
      stock: 27,
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
      imageUrl: '/src/assets/images/product_dark_chocolate_1797921256500.jpg',
      isFeatured: false,
      origin: 'Eastside Craft Cacao Kitchen',
      shelfLife: '9 months cool pantry',
      storageTip: 'Store at 16–20°C away from heat and moisture.',
      nutritionHighlights: ['70% single-origin cacao', 'Low refined cane sugar', 'Vegan & soy-free'],
      createdAt: daysAgoIso(4),
    },
    {
      _id: 'prod_maple_granola',
      sku: 'GB-BAK-119',
      name: 'Maple Pecan & Cranberry Oat Granola',
      category: 'Artisan Bakery',
      description:
        'Oven-toasted rolled oat clusters glazed in pure amber maple syrup with whole pecans, pumpkin seeds, coconut flakes, and tart cranberries.',
      unit: '450 g bag',
      regularPrice: 8.8,
      discountedPrice: 6.95,
      stock: 24,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/product_maple_granola_1797921302099.jpg',
      isFeatured: false,
      origin: 'Old Mill Morning Bakehouse',
      shelfLife: '4 months sealed',
      storageTip: 'Keep sealed in an airtight glass jar for crisp clusters.',
      nutritionHighlights: ['Whole-grain rolled oats', 'Sweetened with pure maple', '6g fiber per serving'],
      createdAt: daysAgoIso(3),
    },
    {
      _id: 'prod_heirloom_carrots',
      sku: 'GB-PRD-120',
      name: 'Rainbow Heirloom Carrots Bunch',
      category: 'Fresh Produce',
      description:
        'Sweet purple, golden, cream, and orange heirloom carrots pulled fresh with lush leafy tops—outstanding roasted with olive oil and thyme.',
      unit: '750 g bunch',
      regularPrice: 5.4,
      discountedPrice: 4.2,
      stock: 32,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_heirloom_carrots_1797921303092.jpg',
      isFeatured: false,
      origin: 'North Valley Sandy Loam Plot',
      shelfLife: '10 days chilled',
      storageTip: 'Trim greens before storing roots wrapped in damp towel.',
      nutritionHighlights: ['Rich beta-carotene & anthocyanins', 'Crisp garden sweetness', 'Unpeeled organic skin'],
      createdAt: daysAgoIso(3),
    },
    {
      _id: 'prod_cold_pressed_juice',
      sku: 'GB-BEV-121',
      name: 'Cold-Pressed Greens & Ginger Juice Duo',
      category: 'Beverages',
      description:
        'Pair of raw hydraulic-pressed glass bottles: vibrant kale-apple-cucumber green elixir and warming carrot-turmeric-ginger tonic.',
      unit: '2 × 350 ml',
      regularPrice: 11.4,
      discountedPrice: 8.9,
      stock: 17,
      storeId: 'store_cedar',
      storeName: 'Cedar Grove Roasters & Market',
      imageUrl: '/src/assets/images/product_cold_pressed_juice_1797921301603.jpg',
      isFeatured: false,
      origin: 'Cedar Press Bar',
      shelfLife: '4 days refrigerated',
      storageTip: 'Keep strictly chilled; shake gently before pouring.',
      nutritionHighlights: ['Never pasteurized or diluted', 'Zero added sugar', 'Pressed fresh every morning'],
      createdAt: daysAgoIso(2),
    },
    {
      _id: 'prod_olive_oil_bottle',
      sku: 'GB-PNT-122',
      name: 'Early-Harvest Extra Virgin Olive Oil',
      category: 'Pantry Staples',
      description:
        'Peppery, grassy single-estate cold-pressed extra virgin olive oil bottled in UV-protective dark green glass for salads and dipping.',
      unit: '500 ml bottle',
      regularPrice: 16.9,
      discountedPrice: 13.5,
      stock: 21,
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      imageUrl: '/src/assets/images/product_olive_oil_bottle_1797921301899.jpg',
      isFeatured: false,
      origin: 'Coastal Grove Press',
      shelfLife: '18 months cool dark pantry',
      storageTip: 'Keep away from stovetop heat and replace cork tightly.',
      nutritionHighlights: ['Cold-pressed first harvest', 'High oleocanthal polyphenols', 'Monounsaturated heart fats'],
      createdAt: daysAgoIso(2),
    },
    {
      _id: 'prod_farm_eggs',
      sku: 'GB-DRY-123',
      name: 'Heritage Pasture-Raised Egg Dozen',
      category: 'Dairy & Eggs',
      description:
        'Speckled brown, cream, and pale blue heirloom eggs laid by free-foraging hens fed organic grains and fresh pasture clover.',
      unit: '12 eggs',
      regularPrice: 7.4,
      discountedPrice: 5.9,
      stock: 28,
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      imageUrl: '/src/assets/images/product_farm_eggs_1797921302581.jpg',
      isFeatured: false,
      origin: 'Old Mill Open Pasture Coop',
      shelfLife: '21 days refrigerated',
      storageTip: 'Store inside original carton on middle fridge shelf.',
      nutritionHighlights: ['Deep amber Omega-3 yolks', '7g complete protein per egg', 'Certified humane pasture'],
      createdAt: daysAgoIso(1),
    },
    {
      _id: 'prod_organic_apples',
      sku: 'GB-PRD-124',
      name: 'Crisp Honeycrisp Orchard Apples',
      category: 'Fresh Produce',
      description:
        'Juicy, explosively crisp crimson-gold Honeycrisp apples hand-harvested from high-elevation trees for balanced sweet-tart crunch.',
      unit: '1.5 kg bag',
      regularPrice: 7.6,
      discountedPrice: 5.95,
      stock: 46,
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      imageUrl: '/src/assets/images/product_organic_apples_1797921304603.jpg',
      isFeatured: false,
      origin: 'Meadowbrook High Ridge Orchard',
      shelfLife: '14–21 days chilled',
      storageTip: 'Refrigerate in crisper drawer to maintain peak snap.',
      nutritionHighlights: ['Rich in soluble pectin fiber', 'Zero synthetic wax glaze', 'Locally picked this week'],
      createdAt: daysAgoIso(1),
    },
  ];

  const orders: OrderRecord[] = [
    {
      _id: 'ord_1001',
      orderNumber: 'GB-2026-1001',
      customerId: 'user_cust_demo',
      customerName: 'Amina Chowdhury',
      customerEmail: 'buyer.sample@example.com',
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      items: [
        {
          productId: 'prod_avocados',
          name: 'Organic Hass Avocados & Vine Tomatoes',
          imageUrl: '/src/assets/images/product_organic_produce_1797496521435.jpg',
          unit: '1 kg pack',
          unitPrice: 6.75,
          quantity: 2,
          lineTotal: 13.5,
        },
        {
          productId: 'prod_oranges',
          name: 'Sun-Ripened Valencia Oranges',
          imageUrl: '/src/assets/images/product_valencia_oranges_1797537708005.jpg',
          unit: '2 kg bag',
          unitPrice: 4.95,
          quantity: 2,
          lineTotal: 9.9,
        },
      ],
      subtotal: 23.4,
      discountAmount: 0,
      deliveryCharge: 4.99,
      totalAmount: 28.39,
      paymentMethod: 'Stripe',
      paymentStatus: 'Paid',
      orderStatus: 'Delivered',
      transactionId: 'STR-GB-884102',
      deliveryInfo: {
        customerName: 'Amina Chowdhury',
        contactNumber: '+1 (555) 301-4490',
        deliveryAddress: '214 Maplewood Terrace, Apt 4B',
      },
      createdAt: daysAgoIso(4),
      updatedAt: daysAgoIso(4),
    },
    {
      _id: 'ord_1002',
      orderNumber: 'GB-2026-1002',
      customerId: 'user_cust_demo',
      customerName: 'Amina Chowdhury',
      customerEmail: 'buyer.sample@example.com',
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      items: [
        {
          productId: 'prod_milk',
          name: 'Farmstead Whole Milk & Pasture Eggs',
          imageUrl: '/src/assets/images/product_artisan_dairy_1797496521754.jpg',
          unit: '1 L + 6 pcs',
          unitPrice: 7.9,
          quantity: 2,
          lineTotal: 15.8,
        },
        {
          productId: 'prod_sourdough',
          name: 'Country Sourdough Boule & Wildflower Honey',
          imageUrl: '/src/assets/images/product_bakery_pantry_1797496518272.jpg',
          unit: '750 g loaf',
          unitPrice: 9.6,
          quantity: 1,
          lineTotal: 9.6,
        },
      ],
      subtotal: 25.4,
      discountAmount: 0,
      deliveryCharge: 4.99,
      totalAmount: 30.39,
      paymentMethod: 'Stripe',
      paymentStatus: 'Paid',
      orderStatus: 'Out for Delivery',
      transactionId: 'STR-GB-884290',
      deliveryInfo: {
        customerName: 'Amina Chowdhury',
        contactNumber: '+1 (555) 301-4490',
        deliveryAddress: '214 Maplewood Terrace, Apt 4B',
      },
      createdAt: daysAgoIso(2),
      updatedAt: daysAgoIso(1),
    },
    {
      _id: 'ord_1003',
      orderNumber: 'GB-2026-1003',
      customerId: 'user_cust_demo',
      customerName: 'Amina Chowdhury',
      customerEmail: 'buyer.sample@example.com',
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      items: [
        {
          productId: 'prod_olive_crate',
          name: 'Cold-Pressed Olive Oil & Pantry Crate',
          imageUrl: '/src/assets/images/hero_pantry_express_1797496520263.jpg',
          unit: '500 ml + crate',
          unitPrice: 19.5,
          quantity: 2,
          lineTotal: 39.0,
        },
        {
          productId: 'prod_coffee',
          name: 'Single-Origin Highland Coffee Beans',
          imageUrl: '/src/assets/images/product_coffee_beans_1797537707512.jpg',
          unit: '340 g bag',
          unitPrice: 12.9,
          quantity: 1,
          lineTotal: 12.9,
        },
      ],
      subtotal: 51.9,
      discountAmount: 0,
      deliveryCharge: 0,
      totalAmount: 51.9,
      paymentMethod: 'COD',
      paymentStatus: 'Unpaid',
      orderStatus: 'Pending',
      transactionId: 'COD-GB-884415',
      deliveryInfo: {
        customerName: 'Amina Chowdhury',
        contactNumber: '+1 (555) 301-4490',
        deliveryAddress: '214 Maplewood Terrace, Apt 4B',
      },
      createdAt: daysAgoIso(1),
      updatedAt: daysAgoIso(1),
    },
  ];

  const transactions: TransactionRecord[] = orders.map((o, idx) => ({
    _id: `txn_${idx + 1}`,
    transactionId: o.transactionId,
    orderId: o._id,
    orderNumber: o.orderNumber,
    customerId: o.customerId,
    customerName: o.customerName,
    storeId: o.storeId,
    storeName: o.storeName,
    amount: o.totalAmount,
    paymentMethod: o.paymentMethod,
    paymentStatus: o.paymentStatus,
    createdAt: o.createdAt,
  }));

  const coupons: CouponRecord[] = [
    {
      _id: 'coup_green10',
      code: 'GREEN10',
      discountPercent: 10,
      minOrderAmount: 20,
      maxUses: 500,
      usedCount: 14,
      expiresAt: '2028-12-31T23:59:59.000Z',
      isActive: true,
      createdAt: daysAgoIso(20),
    },
    {
      _id: 'coup_harvest15',
      code: 'HARVEST15',
      discountPercent: 15,
      minOrderAmount: 40,
      maxUses: 250,
      usedCount: 7,
      expiresAt: '2028-12-31T23:59:59.000Z',
      isActive: true,
      createdAt: daysAgoIso(15),
    },
    {
      _id: 'coup_fresh20',
      code: 'FRESH20',
      discountPercent: 20,
      minOrderAmount: 55,
      maxUses: 150,
      usedCount: 5,
      expiresAt: '2028-12-31T23:59:59.000Z',
      isActive: true,
      createdAt: daysAgoIso(8),
    },
    {
      _id: 'coup_weekend5',
      code: 'WEEKEND5',
      discountPercent: 5,
      minOrderAmount: 15,
      maxUses: 1000,
      usedCount: 23,
      expiresAt: '2028-12-31T23:59:59.000Z',
      isActive: true,
      createdAt: daysAgoIso(5),
    },
  ];

  const reviews: ReviewRecord[] = [
    {
      _id: 'rev_1',
      productId: 'prod_avocados',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Avocados arrived at ideal ripeness and the vine tomatoes were super sweet.',
      createdAt: daysAgoIso(3),
    },
    {
      _id: 'rev_2',
      productId: 'prod_oranges',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Juicy and fragrant—one 2 kg bag made fresh juice for the whole weekend.',
      createdAt: daysAgoIso(3),
    },
    {
      _id: 'rev_3',
      productId: 'prod_milk',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'The cream top on the glass milk bottle is rich and the pasture eggs have deep golden yolks.',
      createdAt: daysAgoIso(2),
    },
    {
      _id: 'rev_4',
      productId: 'prod_sourdough',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Crisp hearth crust with a tender open crumb, and the raw wildflower honey tastes incredible.',
      createdAt: daysAgoIso(2),
    },
    {
      _id: 'rev_5',
      productId: 'prod_wildflower_honey',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Rich floral aroma—amazing drizzled over Greek yogurt and morning oats.',
      createdAt: daysAgoIso(2),
    },
    {
      _id: 'rev_6',
      productId: 'prod_ripe_mangoes',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Sweet, zero fiber strings, and arrived perfectly cushioned in the box.',
      createdAt: daysAgoIso(1),
    },
    {
      _id: 'rev_7',
      productId: 'prod_green_tea',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Vibrant emerald color and smooth finish with zero bitterness.',
      createdAt: daysAgoIso(1),
    },
    {
      _id: 'rev_8',
      productId: 'prod_maple_granola',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 4,
      comment: 'Super crunchy pecan clusters and not overly sweet.',
      createdAt: daysAgoIso(1),
    },
    {
      _id: 'rev_9',
      productId: 'prod_farm_eggs',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Bright orange yolks and every single egg arrived spotless.',
      createdAt: daysAgoIso(1),
    },
    {
      _id: 'rev_10',
      productId: 'prod_organic_apples',
      userId: 'user_cust_demo',
      userName: 'Amina Chowdhury',
      userPhoto: '',
      rating: 5,
      comment: 'Classic Honeycrisp snap and super juicy—already reordering next week.',
      createdAt: daysAgoIso(1),
    },
  ];

  const wishlists: WishlistItem[] = [
    {
      userId: 'user_cust_demo',
      productId: 'prod_sourdough',
      createdAt: daysAgoIso(2),
    },
  ];

  return {
    users,
    stores,
    products,
    carts: {},
    orders,
    transactions,
    coupons,
    reviews,
    wishlists,
  };
}

let dbCache: DatabaseSchema | null = null;
let activeEngine: 'mongodb' | 'local-json' = 'local-json';
let catalogRevision = 1;

export function getCatalogRevision(): number {
  return catalogRevision;
}

const LEGACY_DEMO_USER_IDS = new Set([
  'user_mgr_meadowbrook',
  'user_mgr_valley',
  'user_mgr_harbor',
  'user_mgr_cedar',
  'user_cust_demo',
  'user_admin_default',
]);

const LEGACY_DEMO_EMAILS = new Set([
  'meadowbrook.manager@greenbasket.app',
  'valley.manager@greenbasket.app',
  'harbor.manager@greenbasket.app',
  'cedar.manager@greenbasket.app',
  'customer@greenbasket.app',
  'google.shopper@greenbasket.app',
]);

function hasValidPasswordHash(hash: string | undefined): boolean {
  if (!hash || !hash.includes(':')) return false;
  const [salt, hex] = hash.split(':');
  return Boolean(salt && hex && hex.length >= 64);
}

function syncDbIntegrity(schema: DatabaseSchema): boolean {
  let mutated = false;
  const nowIso = new Date().toISOString();

  const userByEmail = new Map<string, UserRecord>();
  for (const rawUser of schema.users) {
    const cleanEmail = String(rawUser.email || '').trim().toLowerCase();
    const cleanName = String(rawUser.name || 'GreenBasket User').trim();
    if (
      !cleanEmail ||
      LEGACY_DEMO_USER_IDS.has(rawUser._id) ||
      LEGACY_DEMO_EMAILS.has(cleanEmail)
    ) {
      mutated = true;
      continue;
    }

    const validRole: UserRole =
      rawUser.role === 'admin' || rawUser.role === 'manager' ? rawUser.role : 'customer';

    const user: UserRecord = {
      ...rawUser,
      name: cleanName,
      email: cleanEmail,
      role: validRole,
      photoUrl: typeof rawUser.photoUrl === 'string' ? rawUser.photoUrl.trim() : '',
      isActive: typeof rawUser.isActive === 'boolean' ? rawUser.isActive : true,
      createdAt: rawUser.createdAt || nowIso,
    };

    if (
      user.name !== rawUser.name ||
      user.email !== rawUser.email ||
      user.role !== rawUser.role ||
      user.photoUrl !== rawUser.photoUrl ||
      user.isActive !== rawUser.isActive ||
      user.createdAt !== rawUser.createdAt
    ) {
      mutated = true;
    }

    const prev = userByEmail.get(cleanEmail);
    if (!prev) {
      userByEmail.set(cleanEmail, user);
    } else {
      mutated = true;
      const prevScore = (prev.isActive ? 2 : 0) + (hasValidPasswordHash(prev.passwordHash) ? 1 : 0);
      const nextScore = (user.isActive ? 2 : 0) + (hasValidPasswordHash(user.passwordHash) ? 1 : 0);
      const prevTs = userRecordTimestamp(prev);
      const nextTs = userRecordTimestamp(user);
      if (nextScore > prevScore || (nextScore === prevScore && nextTs >= prevTs)) {
        userByEmail.set(cleanEmail, user);
      }
    }
  }
  schema.users = Array.from(userByEmail.values());

  const storeMap = new Map(schema.stores.map((s) => [s._id, s]));
  schema.users = schema.users.map((u) => {
    if (u.storeId && storeMap.has(u.storeId)) {
      const storeName = storeMap.get(u.storeId)!.name;
      if (u.storeName !== storeName) {
        mutated = true;
        return { ...u, storeName };
      }
    }
    return u;
  });

  schema.products = schema.products.map((p) => {
    const store = storeMap.get(p.storeId);
    const nextStoreName = store ? store.name : p.storeName;
    const nextCreatedAt = p.createdAt || nowIso;
    if (nextStoreName !== p.storeName || nextCreatedAt !== p.createdAt) {
      mutated = true;
      return { ...p, storeName: nextStoreName, createdAt: nextCreatedAt };
    }
    return p;
  });

  const seenCoupons = new Set<string>();
  const cleanCoupons: CouponRecord[] = [];
  for (const c of schema.coupons) {
    const code = String(c.code || '').trim().toUpperCase();
    if (!code || seenCoupons.has(code)) {
      mutated = true;
      continue;
    }
    seenCoupons.add(code);
    const normalized: CouponRecord = {
      ...c,
      code,
      isActive: typeof c.isActive === 'boolean' ? c.isActive : true,
      createdAt: c.createdAt || nowIso,
    };
    if (normalized.code !== c.code || normalized.isActive !== c.isActive || normalized.createdAt !== c.createdAt) {
      mutated = true;
    }
    cleanCoupons.push(normalized);
  }
  schema.coupons = cleanCoupons;

  const validUserIds = new Set(schema.users.map((u) => u._id));
  const validProductIds = new Set(schema.products.map((p) => p._id));

  const seenWishlists = new Set<string>();
  const cleanWishlists: WishlistItem[] = [];
  for (const w of schema.wishlists) {
    const key = `${w.userId}:${w.productId}`;
    if (!validUserIds.has(w.userId) || !validProductIds.has(w.productId) || seenWishlists.has(key)) {
      mutated = true;
      continue;
    }
    seenWishlists.add(key);
    cleanWishlists.push({ ...w, createdAt: w.createdAt || nowIso });
  }
  schema.wishlists = cleanWishlists;

  const cleanReviews = schema.reviews.filter((r) => validProductIds.has(r.productId));
  if (cleanReviews.length !== schema.reviews.length) {
    schema.reviews = cleanReviews;
    mutated = true;
  }

  return mutated;
}

function enrichCatalog(schema: DatabaseSchema): DatabaseSchema {
  const initialSeed = createInitialSeed();
  const seedProducts = new Map(initialSeed.products.map((p) => [p._id, p]));
  let mutated = false;
  for (const demoId of LEGACY_DEMO_USER_IDS) {
    if (demoId in schema.carts) {
      delete schema.carts[demoId];
      mutated = true;
    }
  }
  const cleanOrders = schema.orders.filter((o) => !LEGACY_DEMO_USER_IDS.has(o.customerId));
  if (cleanOrders.length !== schema.orders.length) {
    const validOrderIds = new Set(cleanOrders.map((o) => o._id));
    schema.orders = cleanOrders;
    schema.transactions = schema.transactions.filter((t) => validOrderIds.has(t.orderId));
    mutated = true;
  }

  const seedStores = new Map(initialSeed.stores.map((s) => [s._id, s]));
  const existingStoreIds = new Set(schema.stores.map((s) => s._id));
  const existingProductIds = new Set(schema.products.map((p) => p._id));
  const existingCouponCodes = new Set(schema.coupons.map((c) => c.code.toUpperCase()));
  const existingReviewIds = new Set(schema.reviews.map((r) => r._id));

  for (const store of initialSeed.stores) {
    if (!existingStoreIds.has(store._id)) {
      schema.stores.push({ ...store, managerId: undefined });
      existingStoreIds.add(store._id);
      mutated = true;
    }
  }

  schema.stores = schema.stores.map((store) => {
    const seeded = seedStores.get(store._id);
    if (!store.coverPhotoUrl && seeded?.coverPhotoUrl) {
      mutated = true;
      return { ...store, coverPhotoUrl: seeded.coverPhotoUrl };
    }
    return store;
  });

  schema.products = schema.products.map((prod) => {
    const seeded = seedProducts.get(prod._id);
    const upgradedImg = LEGACY_SVG_UPGRADES[prod.imageUrl] || prod.imageUrl;
    if (upgradedImg !== prod.imageUrl) mutated = true;
    if (seeded && (!prod.origin || !prod.nutritionHighlights || !prod.sku)) {
      mutated = true;
      return {
        ...prod,
        imageUrl: upgradedImg,
        sku: prod.sku ?? seeded.sku,
        origin: prod.origin ?? seeded.origin,
        shelfLife: prod.shelfLife ?? seeded.shelfLife,
        storageTip: prod.storageTip ?? seeded.storageTip,
        nutritionHighlights: prod.nutritionHighlights ?? seeded.nutritionHighlights,
      };
    }
    return upgradedImg !== prod.imageUrl ? { ...prod, imageUrl: upgradedImg } : prod;
  });

  for (const prod of initialSeed.products) {
    if (!existingProductIds.has(prod._id)) {
      schema.products.push(prod);
      existingProductIds.add(prod._id);
      mutated = true;
    }
  }

  for (const coup of initialSeed.coupons) {
    if (!existingCouponCodes.has(coup.code.toUpperCase())) {
      schema.coupons.push(coup);
      existingCouponCodes.add(coup.code.toUpperCase());
      mutated = true;
    }
  }

  for (const rev of initialSeed.reviews) {
    if (!existingReviewIds.has(rev._id)) {
      schema.reviews.push(rev);
      existingReviewIds.add(rev._id);
      mutated = true;
    }
  }

  const nowIso = new Date().toISOString();
  for (const seedMgr of getConfiguredStoreManagers()) {
    const store = schema.stores.find((s) => s._id === seedMgr.storeId);
    if (!store) continue;
    let existingMgr = schema.users.find(
      (u) =>
        u._id === seedMgr._id ||
        u.email.toLowerCase() === seedMgr.email.toLowerCase()
    );
    if (!existingMgr) {
      existingMgr = {
        _id: seedMgr._id,
        name: seedMgr.name,
        email: seedMgr.email,
        passwordHash: hashSeedPassword(seedMgr.password),
        photoUrl: '',
        role: 'manager',
        storeId: store._id,
        storeName: store.name,
        isActive: true,
        createdAt: nowIso,
        lastLoginAt: nowIso,
      };
      schema.users.push(existingMgr);
      mutated = true;
    }
    if (
      !store.managerId ||
      LEGACY_DEMO_USER_IDS.has(store.managerId) ||
      !schema.users.some((u) => u._id === store.managerId)
    ) {
      store.managerId = existingMgr._id;
      mutated = true;
    }
  }

  const repaired = syncDbIntegrity(schema);
  if (mutated || repaired) {
    saveDb(schema);
    if (repaired) {
      console.log('GreenBasket database integrity check repaired user/catalog records.');
    }
  }
  return schema;
}

export async function initDb(): Promise<{ engine: 'mongodb' | 'local-json' }> {
  if (isMongoConfigured()) {
    try {
      mongoLastUriFingerprint = fingerprintUri(getCleanMongoUri());
      const fromMongo = await connectMongoAndLoad(createInitialSeed);
      if (fromMongo) {
        activeEngine = 'mongodb';
        mongoLastStatus = 'connected';
        mongoLastReason = undefined;
        mongoLastLoggedReason = undefined;
        dbCache = enrichCatalog(fromMongo);
        console.log('GreenBasket connected to MongoDB persistence.');
        return { engine: 'mongodb' };
      }
    } catch (err) {
      if (client) {
        await client.close().catch(() => {});
        client = null;
      }
      mongoDb = null;
      const reason = classifyMongoError(err);
      mongoLastStatus = 'connection-failed';
      mongoLastReason = reason;
      mongoLastHint = getMongoErrorCodeHint(err, getCleanMongoUri());
      mongoLastLoggedReason = reason;
      mongoLastRetryAt = Date.now();
      if (reason === 'auth-failed') {
        console.warn(
          'MongoDB authentication failed (auth-failed). Verify MONGODB_URI username/password and URL-encode special characters; using local JSON store until credentials are updated.'
        );
      } else {
        console.warn(
          'MongoDB unavailable, falling back to local persistent JSON store:',
          reason
        );
      }
    }
  } else {
    mongoLastStatus = 'not-configured';
    mongoLastReason = undefined;
    mongoLastLoggedReason = undefined;
  }

  activeEngine = 'local-json';
  getDb();
  return { engine: 'local-json' };
}

export function getStorageEngine(): 'mongodb' | 'local-json' {
  return activeEngine;
}

export function getDb(): DatabaseSchema {
  if (dbCache) return dbCache;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
  } catch {
    // Read-only filesystem fallback (serverless with in-memory/MongoDB state)
  }
  if (fs.existsSync(DATA_FILE)) {
    try {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
      if (parsed && Array.isArray(parsed.products) && Array.isArray(parsed.users)) {
        dbCache = enrichCatalog({
          users: parsed.users ?? [],
          stores: parsed.stores ?? [],
          products: parsed.products ?? [],
          carts: parsed.carts ?? {},
          orders: parsed.orders ?? [],
          transactions: parsed.transactions ?? [],
          coupons: parsed.coupons ?? [],
          reviews: parsed.reviews ?? [],
          wishlists: parsed.wishlists ?? [],
        });
        return dbCache;
      }
    } catch {
      // Re-seed if file is unreadable
    }
  }
  dbCache = enrichCatalog(createInitialSeed());
  return dbCache;
}

function persistLocalJson(db: DatabaseSchema): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${DATA_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    if (activeEngine !== 'mongodb') {
      console.warn('Could not persist local JSON database:', (err as Error).message);
    }
  }
}

export function saveDb(db: DatabaseSchema): void {
  dbCache = db;
  catalogRevision += 1;
  if (activeEngine === 'mongodb') {
    queueMongoSync(db);
  }
  persistLocalJson(db);
}

export function toPublicUser(user: UserRecord): PublicUser {
  const { passwordHash: _ignored, ...rest } = user;
  return {
    ...rest,
    name: rest.name.trim(),
    email: rest.email.trim().toLowerCase(),
    photoUrl: rest.photoUrl || '',
  };
}

export function generateId(prefix: string): string {
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

const MAX_USER_NOTIFICATIONS = 25;
const memoryNotifications = new Map<string, NotificationRecord[]>();
let notificationIndexReady = false;

async function ensureNotificationIndex(): Promise<void> {
  if (notificationIndexReady || !mongoDb) return;
  try {
    await mongoDb
      .collection<NotificationRecord>('notifications')
      .createIndex({ userId: 1, createdAt: -1 }, { name: 'idx_notifications_user_date' });
    notificationIndexReady = true;
  } catch {
    // Non-fatal; query still works without the index
  }
}

function getLocalNotificationsBucket(userId: string): NotificationRecord[] {
  const db = getDb();
  if (!db.notifications) db.notifications = {};
  const list = db.notifications[userId] || memoryNotifications.get(userId) || [];
  db.notifications[userId] = list.slice(0, MAX_USER_NOTIFICATIONS);
  return db.notifications[userId];
}

function saveLocalNotificationsBucket(userId: string, list: NotificationRecord[]): void {
  const db = getDb();
  if (!db.notifications) db.notifications = {};
  const trimmed = list.slice(0, MAX_USER_NOTIFICATIONS);
  if (trimmed.length > 0) {
    db.notifications[userId] = trimmed;
    memoryNotifications.set(userId, trimmed);
  } else {
    delete db.notifications[userId];
    memoryNotifications.delete(userId);
  }
  persistLocalJson(db);
}

export async function getNotificationsForUser(userId: string): Promise<NotificationRecord[]> {
  if (!userId) return [];
  if (activeEngine === 'mongodb' && mongoDb) {
    try {
      await ensureNotificationIndex();
      return await mongoDb
        .collection<NotificationRecord>('notifications')
        .find({ userId })
        .sort({ createdAt: -1 })
        .limit(MAX_USER_NOTIFICATIONS)
        .toArray();
    } catch {
      // Fall back to local store
    }
  }
  return getLocalNotificationsBucket(userId).slice(0, MAX_USER_NOTIFICATIONS);
}

export async function addNotificationForUser(
  userId: string,
  input: { id?: string; message: string; variant: NotificationVariant; createdAt?: string }
): Promise<NotificationRecord> {
  const record: NotificationRecord = {
    id: input.id?.trim() || generateId('notif'),
    userId,
    message: input.message.trim().slice(0, 300),
    variant: input.variant,
    createdAt: input.createdAt || new Date().toISOString(),
    read: false,
  };

  if (activeEngine === 'mongodb' && mongoDb) {
    try {
      await ensureNotificationIndex();
      const col = mongoDb.collection<NotificationRecord>('notifications');
      await col.updateOne(
        { id: record.id, userId },
        { $setOnInsert: record },
        { upsert: true }
      );
      const stale = await col
        .find({ userId }, { projection: { id: 1 } })
        .sort({ createdAt: -1 })
        .skip(MAX_USER_NOTIFICATIONS)
        .toArray();
      if (stale.length > 0) {
        await col.deleteMany({
          userId,
          id: { $in: stale.map((item) => item.id) },
        });
      }
      return record;
    } catch {
      // Fall back to local store
    }
  }

  const existing = getLocalNotificationsBucket(userId);
  if (!existing.some((item) => item.id === record.id)) {
    saveLocalNotificationsBucket(userId, [record, ...existing]);
  }
  return record;
}

export async function markNotificationRead(userId: string, id: string): Promise<boolean> {
  if (!userId || !id) return false;
  if (activeEngine === 'mongodb' && mongoDb) {
    try {
      const result = await mongoDb
        .collection<NotificationRecord>('notifications')
        .updateOne({ userId, id }, { $set: { read: true } });
      return result.matchedCount > 0;
    } catch {
      // Fall back to local store
    }
  }
  const existing = getLocalNotificationsBucket(userId);
  let updated = false;
  const next = existing.map((item) => {
    if (item.id === id) {
      updated = true;
      return { ...item, read: true };
    }
    return item;
  });
  if (updated) {
    saveLocalNotificationsBucket(userId, next);
  }
  return updated;
}

export async function markAllNotificationsRead(userId: string): Promise<void> {
  if (!userId) return;
  if (activeEngine === 'mongodb' && mongoDb) {
    try {
      await mongoDb
        .collection<NotificationRecord>('notifications')
        .updateMany({ userId, read: false }, { $set: { read: true } });
      return;
    } catch {
      // Fall back to local store
    }
  }
  const existing = getLocalNotificationsBucket(userId);
  if (existing.some((item) => !item.read)) {
    saveLocalNotificationsBucket(
      userId,
      existing.map((item) => ({ ...item, read: true }))
    );
  }
}

export async function clearNotificationsForUser(userId: string): Promise<void> {
  if (!userId) return;
  if (activeEngine === 'mongodb' && mongoDb) {
    try {
      await mongoDb.collection<NotificationRecord>('notifications').deleteMany({ userId });
      return;
    } catch {
      // Fall back to local store
    }
  }
  saveLocalNotificationsBucket(userId, []);
}
