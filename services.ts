/**
 * GreenBasket Backend Services (Payments, ImgBB Uploads, Multi-Provider AI & Analytics)
 *
 * Consolidated helper module for:
 * 1. Callback URLs, ImgBB image uploads (`IMGBB_API_KEY`), and Stripe Checkout (`STRIPE_SECRET_KEY`).
 * 2. Groq / Gemini / Grok (xAI) AI Grocery Shopping Assistant (`GROQ_API_KEY`, `GEMINI_API_KEY`, `GROK_API_KEY`, or `XAI_API_KEY`).
 * 3. Pure KPI, chart-series, and catalog filter/pagination helpers.
 *
 * No secret keys are ever returned to the browser.
 */

import type { Request } from 'express';
import Stripe from 'stripe';
import type {
  CouponRecord,
  OrderRecord,
  ProductRecord,
  ReviewRecord,
  StoreRecord,
  TransactionRecord,
  UserRecord,
} from './db.js';

// ---------------------------------------------------------------------------
// 1. Callback URLs, ImgBB Uploads & Stripe Checkout
// ---------------------------------------------------------------------------

function sanitizeHttpBaseUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function getCallbackBaseUrls(req: Request): { clientUrl: string; serverUrl: string } {
  const reqProtocol = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || req.protocol || 'http';
  const reqHost = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host') || 'localhost:3000';
  const inferredOrigin = sanitizeHttpBaseUrl(`${reqProtocol}://${reqHost}`) || 'http://localhost:3000';

  const clientUrl =
    sanitizeHttpBaseUrl(process.env.CLIENT_URL) ||
    sanitizeHttpBaseUrl(process.env.FRONTEND_URL) ||
    sanitizeHttpBaseUrl(process.env.APP_URL) ||
    inferredOrigin;

  const serverUrl =
    sanitizeHttpBaseUrl(process.env.SERVER_URL) ||
    sanitizeHttpBaseUrl(process.env.APP_URL) ||
    inferredOrigin;

  return { clientUrl, serverUrl };
}

export function isImgbbConfigured(): boolean {
  return Boolean(process.env.IMGBB_API_KEY?.trim());
}

export function isStripeConfigured(): boolean {
  return Boolean(process.env.STRIPE_SECRET_KEY?.trim());
}

function getStripeClient(): Stripe {
  const key = process.env.STRIPE_SECRET_KEY?.trim();
  if (!key) {
    const err = new Error('Stripe is not configured on the server (missing STRIPE_SECRET_KEY).');
    (err as Error & { statusCode?: number }).statusCode = 503;
    throw err;
  }
  return new Stripe(key);
}

/** Checks the file's leading magic bytes so renamed non-image files are rejected. */
export function hasValidImageMagicBytes(buffer: Buffer, mimetype: string): boolean {
  if (buffer.length < 12) return false;
  if (mimetype === 'image/jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  if (mimetype === 'image/png') {
    return (
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47
    );
  }
  if (mimetype === 'image/gif') {
    return (
      buffer[0] === 0x47 &&
      buffer[1] === 0x49 &&
      buffer[2] === 0x46 &&
      buffer[3] === 0x38
    );
  }
  if (mimetype === 'image/webp') {
    return (
      buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buffer.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  return false;
}

export async function uploadBufferToImgbb(params: {
  buffer: Buffer;
  originalName: string;
}): Promise<{ url: string; display_url: string; delete_url?: string }> {
  const apiKey = process.env.IMGBB_API_KEY?.trim();
  if (!apiKey) {
    const err = new Error(
      'ImgBB upload service is not configured yet (IMGBB_API_KEY is missing on the server).'
    );
    (err as Error & { statusCode?: number }).statusCode = 503;
    throw err;
  }

  const base64Image = params.buffer.toString('base64');
  const safeName = params.originalName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'product';
  const form = new URLSearchParams();
  form.set('image', base64Image);
  form.set('name', safeName);

  const response = await fetch(
    `https://api.imgbb.com/1/upload?key=${encodeURIComponent(apiKey)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    }
  );

  const json = (await response.json().catch(() => null)) as {
    success?: boolean;
    data?: { url?: string; display_url?: string; delete_url?: string };
    error?: { message?: string };
  } | null;

  if (!response.ok || !json?.success || !json.data?.display_url) {
    const err = new Error(
      json?.error?.message || `ImgBB upload failed with HTTP ${response.status}.`
    );
    (err as Error & { statusCode?: number }).statusCode = 502;
    throw err;
  }

  return {
    url: json.data.url || json.data.display_url,
    display_url: json.data.display_url,
    delete_url: json.data.delete_url,
  };
}

export async function createStripeCheckoutSession(params: {
  transactionId: string;
  orderNumber: string;
  customerEmail: string;
  totalAmount: number;
  lineSummary: string;
  serverUrl: string;
}): Promise<{ sessionId: string; checkoutUrl: string }> {
  const stripe = getStripeClient();
  const unitAmountCents = Math.max(50, Math.round(params.totalAmount * 100));

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    customer_email: params.customerEmail,
    line_items: [
      {
        price_data: {
          currency: 'usd',
          unit_amount: unitAmountCents,
          product_data: {
            name: `GreenBasket Order ${params.orderNumber}`,
            description: params.lineSummary.slice(0, 200),
          },
        },
        quantity: 1,
      },
    ],
    metadata: {
      transactionId: params.transactionId,
      orderNumber: params.orderNumber,
    },
    success_url: `${params.serverUrl}/api/payments/stripe/success?session_id={CHECKOUT_SESSION_ID}&tran_id=${encodeURIComponent(
      params.transactionId
    )}&order=${encodeURIComponent(params.orderNumber)}`,
    cancel_url: `${params.serverUrl}/api/payments/cancel?tran_id=${encodeURIComponent(
      params.transactionId
    )}&order=${encodeURIComponent(params.orderNumber)}`,
  });

  if (!session.url) {
    throw new Error('Stripe did not return a checkout session URL.');
  }

  return { sessionId: session.id, checkoutUrl: session.url };
}

export async function verifyStripeCheckoutSession(sessionId: string): Promise<{
  paid: boolean;
  transactionId?: string;
}> {
  const stripe = getStripeClient();
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  return {
    paid: session.payment_status === 'paid',
    transactionId: session.metadata?.transactionId,
  };
}

// ---------------------------------------------------------------------------
// 2. Groq / Gemini / Grok (xAI) AI Grocery Shopping Assistant
// ---------------------------------------------------------------------------

interface AiProviderConfig {
  provider: 'groq' | 'gemini' | 'grok';
  label: string;
  apiKey: string;
  endpoint: string;
  model: string;
}

function cleanEnvSecret(raw: string | undefined): string {
  let cleaned = raw?.trim() || '';
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"')) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'"))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned;
}

function isUsableAiKey(val: string): boolean {
  return Boolean(val && !/^(MY_.*KEY|OPTIONAL_.*|REPLACE_WITH_.*)$/i.test(val));
}

export function getAiProviderConfigs(): AiProviderConfig[] {
  const configs: AiProviderConfig[] = [];
  const rawGroq = cleanEnvSecret(process.env.GROQ_API_KEY);
  const rawGemini = cleanEnvSecret(process.env.GEMINI_API_KEY);
  const rawGrok = cleanEnvSecret(process.env.GROK_API_KEY);
  const rawXai = cleanEnvSecret(process.env.XAI_API_KEY);

  const groqBase = (cleanEnvSecret(process.env.GROQ_BASE_URL) || 'https://api.groq.com/openai/v1').replace(/\/+$/, '');
  const groqModel = cleanEnvSecret(process.env.GROQ_MODEL) || 'llama-3.3-70b-versatile';
  const geminiBase = (cleanEnvSecret(process.env.GEMINI_BASE_URL) || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/+$/, '');
  const geminiModel = cleanEnvSecret(process.env.GEMINI_MODEL) || 'gemini-3.5-flash-lite';
  const grokBase = (cleanEnvSecret(process.env.GROK_BASE_URL || process.env.XAI_BASE_URL) || 'https://api.x.ai/v1').replace(/\/+$/, '');
  const grokModel = cleanEnvSecret(process.env.GROK_MODEL || process.env.XAI_MODEL) || 'grok-3-mini';

  const seen = new Set<string>();
  const addGroq = (key: string) => {
    if (!key || seen.has(`groq:${key}`)) return;
    seen.add(`groq:${key}`);
    configs.push({
      provider: 'groq',
      label: 'Groq AI',
      apiKey: key,
      endpoint: `${groqBase}/chat/completions`,
      model: groqModel,
    });
  };
  const addGemini = (key: string) => {
    if (!key || seen.has(`gemini:${key}`)) return;
    seen.add(`gemini:${key}`);
    configs.push({
      provider: 'gemini',
      label: 'Gemini AI',
      apiKey: key,
      endpoint: `${geminiBase}/models/${encodeURIComponent(geminiModel)}:streamGenerateContent?alt=sse`,
      model: geminiModel,
    });
  };
  const addGrok = (key: string) => {
    if (!key || seen.has(`grok:${key}`)) return;
    seen.add(`grok:${key}`);
    configs.push({
      provider: 'grok',
      label: 'Grok AI',
      apiKey: key,
      endpoint: `${grokBase}/chat/completions`,
      model: grokModel,
    });
  };

  const candidates: Array<{ env: 'groq' | 'gemini' | 'grok'; key: string }> = [
    { env: 'groq', key: rawGroq },
    { env: 'gemini', key: rawGemini },
    { env: 'grok', key: rawGrok },
    { env: 'grok', key: rawXai },
  ];

  // Route by explicit key prefix first (prevents mismatch if a key was pasted into another var)
  const deferredGrok: string[] = [];
  for (const item of candidates) {
    if (!isUsableAiKey(item.key)) continue;
    if (item.key.startsWith('gsk_')) addGroq(item.key);
    else if (item.key.startsWith('AIza')) addGemini(item.key);
    else if (item.key.startsWith('xai-')) deferredGrok.push(item.key);
    else if (item.env === 'groq') addGroq(item.key);
    else if (item.env === 'gemini') addGemini(item.key);
    else deferredGrok.push(item.key);
  }
  for (const key of deferredGrok) addGrok(key);

  // Ensure priority order: Groq -> Gemini -> Grok
  const rank: Record<AiProviderConfig['provider'], number> = { groq: 0, gemini: 1, grok: 2 };
  return configs.sort((a, b) => rank[a.provider] - rank[b.provider]);
}

export function isAiAssistantConfigured(): boolean {
  return getAiProviderConfigs().length > 0;
}

export interface AssistantTurn {
  role: 'user' | 'assistant';
  text: string;
}

export interface AssistantCartItemSummary {
  name: string;
  quantity: number;
  unitPrice: number;
  storeName: string;
}

export interface AssistantUserContext {
  name: string;
  email?: string;
  role: string;
  wishlistCount?: number;
  totalOrders?: number;
  recentOrders: Array<{
    orderNumber: string;
    storeName: string;
    orderStatus: string;
    paymentStatus: string;
    totalAmount: number;
    itemCount?: number;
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

export interface GroceryAssistantResult {
  reply: string;
  suggestedProductIds: string[];
  followUpPrompts: string[];
  appliedTip?: string;
}

const FREE_DELIVERY_THRESHOLD = 45;
const FAST_CACHE_TTL_MS = 1_800_000;
const MAX_CACHE_ENTRIES = 400;
const HEDGE_DELAY_MS = 950;
const assistantFastCache = new Map<string, { ts: number; result: GroceryAssistantResult }>();

const PERSONAL_QUERY_RE =
  /\b(my|mine|me|i|order|orders|track|tracking|latest|pending|wishlist|saved|cart|basket|store|stock|low|sales|revenue|profit|platform|admin|total|summary|dashboard|ama|amar|amader|ami)\b/i;

function normalizeQueryKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[?!.,;:]+$/g, '')
    .replace(/\s+/g, ' ');
}

function getCachedReply(key: string): GroceryAssistantResult | null {
  const hit = assistantFastCache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts >= FAST_CACHE_TTL_MS) {
    assistantFastCache.delete(key);
    return null;
  }
  assistantFastCache.delete(key);
  assistantFastCache.set(key, hit);
  return hit.result;
}

function setCachedReply(key: string, result: GroceryAssistantResult): void {
  if (assistantFastCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = assistantFastCache.keys().next().value;
    if (oldestKey) assistantFastCache.delete(oldestKey);
  }
  assistantFastCache.set(key, { ts: Date.now(), result });
}

let cachedCatalogSig = '';
let cachedStoresLine = '';
let cachedCouponsLine = '';
let cachedTopDealsLine = '';
let cachedReviewsLine = '';
let cachedActiveCouponCodes: string[] = [];
let cachedProductIndex: Array<{
  id: string;
  nameLower: string;
  words: string[];
  stock: number;
}> = [];

function getCatalogSignature(
  products: ProductRecord[],
  stores?: StoreRecord[],
  coupons?: CouponRecord[],
  reviews?: ReviewRecord[]
): string {
  const pHead = products[0]?._id ?? '';
  const pTail = products[products.length - 1]?._id ?? '';
  const pSum = products.reduce(
    (s, p) => s + p.stock + Math.round((p.discountedPrice ?? p.regularPrice) * 100),
    0
  );
  const sCount = stores?.length ?? 0;
  const cCount = coupons?.reduce((s, c) => s + c.usedCount + (c.isActive ? 1 : 0), 0) ?? 0;
  const rCount = reviews?.length ?? 0;
  return `${products.length}:${pHead}:${pTail}:${pSum}:${sCount}:${cCount}:${rCount}`;
}

function ensureStaticCatalogLines(
  products: ProductRecord[],
  stores?: StoreRecord[],
  coupons?: CouponRecord[],
  reviews?: ReviewRecord[]
): string {
  const sig = getCatalogSignature(products, stores, coupons, reviews);
  if (sig === cachedCatalogSig) return sig;

  cachedCatalogSig = sig;
  cachedStoresLine = (stores ?? [])
    .filter((s) => s.isActive)
    .map((s) => `${s.name}(${s.neighborhood}, ${s.deliveryEta}, ${s.rating}★)`)
    .join('; ');

  const now = Date.now();
  const activeCoupons = (coupons ?? []).filter(
    (c) => c.isActive && c.usedCount < c.maxUses && new Date(c.expiresAt).getTime() > now
  );
  cachedActiveCouponCodes = activeCoupons.map((c) => c.code);
  cachedCouponsLine = activeCoupons
    .map((c) => `${c.code}(${c.discountPercent}% off $${c.minOrderAmount}+)`)
    .join(', ');

  cachedTopDealsLine = products
    .filter((p) => p.stock > 0 && p.discountedPrice !== null && p.discountedPrice < p.regularPrice)
    .map((p) => ({
      name: p.name,
      eff: p.discountedPrice!,
      pct: Math.round(((p.regularPrice - p.discountedPrice!) / p.regularPrice) * 100),
    }))
    .sort((a, b) => b.pct - a.pct)
    .slice(0, 4)
    .map((d) => `${d.name}(${d.pct}% off $${d.eff.toFixed(2)})`)
    .join('; ');

  const allReviews = reviews ?? [];
  if (allReviews.length > 0) {
    const avg = (allReviews.reduce((s, r) => s + r.rating, 0) / allReviews.length).toFixed(1);
    cachedReviewsLine = `${allReviews.length} reviews, avg ${avg}/5`;
  } else {
    cachedReviewsLine = '';
  }

  cachedProductIndex = products.map((p) => {
    const nameLower = p.name.toLowerCase();
    const words = nameLower
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length >= 4 && !STOP_WORDS.has(w));
    return { id: p._id, nameLower, words, stock: p.stock };
  });

  return sig;
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'what', 'which', 'how', 'can', 'are', 'you', 'from',
  'have', 'that', 'this', 'right', 'now', 'give', 'tell', 'show', 'best', 'good',
  'suggest', 'recommend', 'plan', 'list', 'items', 'item', 'some', 'under', 'over',
  'about', 'please', 'need', 'want', 'make', 'my', 'your', 'in', 'on', 'at', 'to', 'a', 'an', 'of',
]);

/** Selects only the most relevant products for the query to cut input tokens ~60% and speed up TTFT. */
function selectRelevantCatalogLines(
  products: ProductRecord[],
  lowerMsg: string,
  needsDeepDetails: boolean,
  isMetaOnlyQuery: boolean
): string {
  const tokens = lowerMsg
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 3 && !STOP_WORDS.has(t));

  const maxItems = isMetaOnlyQuery ? 4 : 9;

  const scored = products.map((p) => {
    const hay = `${p.name} ${p.category} ${p.storeName} ${p.description}`.toLowerCase();
    let score = p.stock > 0 ? 1 : -5;
    if (p.isFeatured) score += 2;
    if (p.discountedPrice !== null && p.discountedPrice < p.regularPrice) score += 2;
    for (const tok of tokens) {
      if (p.name.toLowerCase().includes(tok)) score += 10;
      else if (p.category.toLowerCase().includes(tok)) score += 6;
      else if (hay.includes(tok)) score += 3;
    }
    return { p, score };
  });

  scored.sort((a, b) => b.score - a.score);
  const picked = scored.slice(0, maxItems).map((s) => s.p);

  return picked
    .map((p) => {
      const eff =
        p.discountedPrice !== null && p.discountedPrice < p.regularPrice
          ? p.discountedPrice
          : p.regularPrice;
      const priceText =
        p.discountedPrice !== null && p.discountedPrice < p.regularPrice
          ? `$${eff.toFixed(2)}(was $${p.regularPrice.toFixed(2)})`
          : `$${eff.toFixed(2)}`;
      const stockText = p.stock <= 0 ? 'OUT' : p.stock <= 8 ? `LOW(${p.stock})` : 'IN';
      if (needsDeepDetails) {
        return `${p.name}|${p.storeName}|${priceText}|${stockText}|origin:${p.origin || 'local'}|shelf:${p.shelfLife || ''}|nut:${p.nutritionHighlights || ''}`;
      }
      return `${p.name}|${priceText}|${stockText}`;
    })
    .join('\n');
}

function buildAssistantContext(params: {
  message: string;
  history: AssistantTurn[];
  products: ProductRecord[];
  stores?: StoreRecord[];
  coupons?: CouponRecord[];
  reviews?: ReviewRecord[];
  cartItems?: AssistantCartItemSummary[];
  userContext?: AssistantUserContext;
}): { systemInstruction: string; prompt: string; sig: string } {
  const lowerMsg = params.message.toLowerCase();
  const needsDeepDetails =
    /storage|keep|shelf|life|expire|nutrition|protein|vitamin|calorie|origin|farm|review|rating|quality/i.test(
      lowerMsg
    );
  const needsStores = /store|deliver|eta|fast|area|hour|open|time|ship|fee|free|cod|stripe|pay/i.test(lowerMsg);
  const needsDeals = /coupon|code|deal|discount|offer|sale|cheap|off|promo|save|budget/i.test(lowerMsg);
  const isOrderOrStatsOnly =
    /\b(order|orders|track|pending|wishlist|sales|revenue|platform|coupon|code|fee|delivery eta|fastest delivery)\b/i.test(
      lowerMsg
    ) && !/\b(meal|dinner|breakfast|lunch|recipe|cook|salmon|avocado|bread|fruit|milk|egg|veg|snack|juice|coffee|buy|eat|basket|under \$)\b/i.test(lowerMsg);

  const sig = ensureStaticCatalogLines(params.products, params.stores, params.coupons, params.reviews);

  const cartSummary = (params.cartItems ?? []).slice(0, 10);
  const cartTotal = cartSummary.reduce((sum, i) => sum + i.unitPrice * i.quantity, 0);
  const freeDeliveryGap = Math.max(0, FREE_DELIVERY_THRESHOLD - cartTotal);
  const nowTs = Date.now();
  const bestCoupon =
    cartTotal > 0
      ? (params.coupons ?? [])
          .filter(
            (c) =>
              c.isActive &&
              c.usedCount < c.maxUses &&
              new Date(c.expiresAt).getTime() > nowTs &&
              cartTotal >= c.minOrderAmount
          )
          .sort((a, b) => b.discountPercent - a.discountPercent)[0]
      : undefined;

  const lines: string[] = [
    'GreenBasket AI: ultra-fast grocery helper. Reply strictly in the EXACT language & script of the CURRENT user message (English->English, Bangla script->Bangla, Roman Banglish->Roman Banglish).',
    'STYLE: 2 short "- " bullets max (20-45 words). **bold** names/prices, backticks around coupon codes like `GREEN10`. No preamble.',
    'SITE: Free delivery $45+ (else $4.99). Hours 7AM-10PM. Pay: Stripe & COD. Support: support@greenbasket.app.',
  ];

  if (needsStores || isOrderOrStatsOnly || params.history.length > 0) {
    lines.push(`Stores: ${cachedStoresLine || 'None'}`);
  }
  if (cachedCouponsLine) {
    lines.push(`Coupons: ${cachedCouponsLine}`);
  }
  if (needsDeals && cachedTopDealsLine) {
    lines.push(`TopDeals: ${cachedTopDealsLine}`);
  }
  if (needsDeepDetails && cachedReviewsLine) {
    lines.push(`Reviews: ${cachedReviewsLine}`);
  }

  if (cartSummary.length > 0) {
    lines.push(
      `Cart: ${cartSummary.map((i) => `${i.quantity}x ${i.name}`).join(', ')} ($${cartTotal.toFixed(2)}, ${
        freeDeliveryGap > 0 ? `$${freeDeliveryGap.toFixed(2)} to free delivery` : 'FREE delivery unlocked'
      }${bestCoupon ? `, best: ${bestCoupon.code}` : ''})`
    );
  }

  if (params.userContext) {
    const u = params.userContext;
    const parts: string[] = [`User: ${u.name}(${u.role})`, `Wishlist:${u.wishlistCount ?? 0}`];
    if (u.recentOrders.length > 0) {
      parts.push(
        `Orders: ${u.recentOrders
          .map(
            (o) =>
              `${o.orderNumber}(${o.storeName}, ${o.orderStatus}, ${o.paymentStatus}, $${o.totalAmount.toFixed(2)}${
                o.itemCount ? `, ${o.itemCount} item` : ''
              })`
          )
          .join('; ')}`
      );
    } else {
      parts.push('Orders: None');
    }
    if (u.role === 'manager' && u.storeStats) {
      parts.push(
        `MyStore[${u.storeName || 'Store'}]: ${u.storeStats.totalProducts} products, ${u.storeStats.lowStockCount} low-stock, ${u.storeStats.outOfStockCount} out, ${u.storeStats.pendingOrders} pending, $${u.storeStats.totalSales.toFixed(2)} sales`
      );
    }
    if (u.role === 'admin' && u.platformSummary) {
      const ps = u.platformSummary;
      parts.push(
        `Platform: ${ps.totalUsers} users, ${ps.totalStores} stores, ${ps.totalProducts} products, ${ps.totalOrders} orders(${ps.pendingOrders} pending), $${ps.totalRevenue.toFixed(2)} rev`
      );
    }
    lines.push(parts.join(' | '));
  } else {
    lines.push('User: Guest (no orders)');
  }

  lines.push('Only use facts above. Never invent data.');
  lines.push('Items:');
  lines.push(selectRelevantCatalogLines(params.products, lowerMsg, needsDeepDetails, isOrderOrStatsOnly));

  const recentContext = params.history
    .slice(-2)
    .map((h) => `${h.role === 'user' ? 'U' : 'A'}:${h.text.slice(0, 110)}`)
    .join('\n');

  const prompt = recentContext
    ? `${recentContext}\nU:${params.message.slice(0, 500)}`
    : params.message.slice(0, 500);

  return {
    systemInstruction: lines.join('\n'),
    prompt,
    sig,
  };
}

/** Fast pre-indexed product matching (<0.1ms) returning up to 3 in-stock matches. */
function inferTopProductFromText(text: string, products: ProductRecord[]): string[] {
  const lower = text.toLowerCase();
  const matched: Array<{ id: string; score: number }> = [];
  const seen = new Set<string>();

  const index =
    cachedProductIndex.length === products.length
      ? cachedProductIndex
      : products.map((p) => {
          const nameLower = p.name.toLowerCase();
          return {
            id: p._id,
            nameLower,
            words: nameLower
              .replace(/[^a-z0-9\s]/g, ' ')
              .split(/\s+/)
              .filter((w) => w.length >= 4 && !STOP_WORDS.has(w)),
            stock: p.stock,
          };
        });

  for (const entry of index) {
    if (entry.nameLower.length >= 4 && lower.includes(entry.nameLower)) {
      matched.push({ id: entry.id, score: 100 + (entry.stock > 0 ? 5 : 0) });
      seen.add(entry.id);
    }
  }

  for (const entry of index) {
    if (seen.has(entry.id) || entry.stock <= 0) continue;
    let hits = 0;
    for (const w of entry.words) {
      if (lower.includes(w)) hits += 1;
    }
    if (hits >= 2) {
      matched.push({ id: entry.id, score: hits * 10 });
    }
  }

  return matched
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map((m) => m.id);
}

/** Instant zero-latency follow-up chips grounded in real live state. */
function buildInstantFollowUps(params: {
  message: string;
  reply: string;
  cartItems?: AssistantCartItemSummary[];
  userContext?: AssistantUserContext;
}): string[] {
  const q = params.message.toLowerCase();
  const chips: string[] = [];
  const cartTotal = (params.cartItems ?? []).reduce((s, i) => s + i.unitPrice * i.quantity, 0);

  if (params.userContext?.role === 'manager') {
    if (!q.includes('low stock')) chips.push('Low stock in my store?');
    if (!q.includes('pending')) chips.push('Pending store orders?');
  } else if (params.userContext?.role === 'admin') {
    if (!q.includes('sales')) chips.push('Platform sales summary?');
    if (!q.includes('pending')) chips.push('Pending orders count?');
  } else if (params.userContext && params.userContext.recentOrders.length > 0 && !q.includes('order')) {
    chips.push('Where is my latest order?');
  }

  if (cartTotal > 0 && cartTotal < FREE_DELIVERY_THRESHOLD) {
    chips.push(`Reach $${FREE_DELIVERY_THRESHOLD} free delivery`);
  }
  if (!q.includes('coupon') && cachedActiveCouponCodes.length > 0) {
    chips.push('Active coupons right now?');
  }
  if (!q.includes('deliver') && !q.includes('store')) {
    chips.push('Fastest delivery store?');
  }
  if (chips.length < 2 && !q.includes('deal')) {
    chips.push('Best deals today?');
  }
  return chips.slice(0, 2);
}

/**
 * Streams a Groq or Grok (xAI) OpenAI-compatible SSE response chunk by chunk.
 */
async function runSingleAiStream(
  provider: AiProviderConfig,
  prompt: string,
  systemInstruction: string,
  signal: AbortSignal,
  onDelta: (chunk: string) => void
): Promise<string> {
  const isGeminiNative = provider.provider === 'gemini' && provider.endpoint.includes(':streamGenerateContent');
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  let requestBody: Record<string, unknown>;

  if (isGeminiNative) {
    headers['x-goog-api-key'] = provider.apiKey;
    requestBody = {
      system_instruction: { parts: [{ text: systemInstruction }] },
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.35, maxOutputTokens: 240 },
    };
  } else {
    headers.Authorization = `Bearer ${provider.apiKey}`;
    requestBody = {
      model: provider.model,
      stream: true,
      temperature: 0.35,
      max_tokens: 240,
      messages: [
        { role: 'system', content: systemInstruction },
        { role: 'user', content: prompt },
      ],
    };
  }

  const response = await fetch(provider.endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify(requestBody),
    signal,
  });

  if (!response.ok) {
    const rawBody = await response.text().catch(() => '');
    let message = '';
    if (rawBody) {
      try {
        const parsed = JSON.parse(rawBody) as {
          error?: { message?: string } | string;
          message?: string;
        };
        if (typeof parsed.error === 'string') {
          message = parsed.error;
        } else if (parsed.error?.message) {
          message = parsed.error.message;
        } else if (parsed.message) {
          message = parsed.message;
        }
      } catch {
        message = rawBody.slice(0, 200);
      }
    }
    const err = new Error(
      message || `${provider.label} request failed (HTTP ${response.status}).`
    ) as Error & { statusCode?: number; nonRetryable?: boolean };
    err.statusCode = response.status === 401 || response.status === 403 ? 502 : response.status;
    err.nonRetryable = response.status >= 400 && response.status < 500 && response.status !== 408;
    throw err;
  }

  if (!response.body) {
    throw new Error(`${provider.label} did not return a readable stream.`);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let text = '';

  try {
    while (true) {
      if (signal.aborted) break;
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith(':') || !line.startsWith('data:')) continue;
        const data = line.slice(5).trim();
        if (!data || data === '[DONE]') continue;
        try {
          const parsed = JSON.parse(data) as {
            choices?: Array<{ delta?: { content?: string } }>;
            candidates?: Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }>;
          };
          const delta = isGeminiNative
            ? parsed.candidates?.[0]?.content?.parts?.map((p) => (p.thought ? '' : p.text || '')).join('')
            : parsed.choices?.[0]?.delta?.content;
          if (typeof delta === 'string' && delta.length > 0) {
            text += delta;
            onDelta(delta);
          }
        } catch {
          // Skip malformed partial SSE frames
        }
      }
    }
  } finally {
    reader.releaseLock();
  }

  return text.trim();
}

async function runHedgedProviderStream(
  provider: AiProviderConfig,
  prompt: string,
  systemInstruction: string,
  externalSignal: AbortSignal | undefined,
  onTextDelta: (chunk: string) => void
): Promise<{ text: string; emitted: boolean }> {
  let emittedAny = false;
  const text = await new Promise<string>((resolve, reject) => {
    let settled = false;
    let winner: number | null = null;
    let firstAttemptFailed = false;
    let hedgeStarted = false;
    const controllers: AbortController[] = [];
    let hedgeTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (hedgeTimer) {
        clearTimeout(hedgeTimer);
        hedgeTimer = null;
      }
      externalSignal?.removeEventListener('abort', onExternalAbort);
    };

    const abortOthers = (keepIdx: number) => {
      controllers.forEach((ctrl, idx) => {
        if (idx !== keepIdx) ctrl.abort();
      });
    };

    const onExternalAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      controllers.forEach((c) => c.abort());
      resolve('');
    };

    if (externalSignal?.aborted) {
      resolve('');
      return;
    }
    externalSignal?.addEventListener('abort', onExternalAbort);

    const launch = (idx: number) => {
      const ctrl = new AbortController();
      controllers[idx] = ctrl;

      runSingleAiStream(provider, prompt, systemInstruction, ctrl.signal, (chunk) => {
        if (settled || externalSignal?.aborted) return;
        if (winner === null) {
          winner = idx;
          if (hedgeTimer) {
            clearTimeout(hedgeTimer);
            hedgeTimer = null;
          }
          abortOthers(idx);
        }
        if (winner !== idx) return;
        emittedAny = true;
        onTextDelta(chunk);
      })
        .then((resultText) => {
          if (settled) return;
          if (winner !== null && winner !== idx) return;
          if (!resultText) {
            if (!hedgeStarted) {
              hedgeStarted = true;
              launch(1);
              return;
            }
            if (!firstAttemptFailed) {
              firstAttemptFailed = true;
              return;
            }
            settled = true;
            cleanup();
            reject(new Error(`Empty response received from ${provider.label}.`));
            return;
          }
          settled = true;
          cleanup();
          abortOthers(idx);
          resolve(resultText);
        })
        .catch((err) => {
          if (settled || externalSignal?.aborted) return;
          const nonRetryable = Boolean((err as { nonRetryable?: boolean })?.nonRetryable);
          if (nonRetryable || (winner === idx && emittedAny)) {
            settled = true;
            cleanup();
            reject(err);
            return;
          }
          if (!hedgeStarted) {
            firstAttemptFailed = true;
            hedgeStarted = true;
            if (hedgeTimer) {
              clearTimeout(hedgeTimer);
              hedgeTimer = null;
            }
            launch(1);
            return;
          }
          if (winner === null) {
            if (!firstAttemptFailed) {
              firstAttemptFailed = true;
              return;
            }
            settled = true;
            cleanup();
            reject(err);
          }
        });
    };

    launch(0);
    hedgeTimer = setTimeout(() => {
      if (!settled && winner === null && !hedgeStarted && !externalSignal?.aborted) {
        hedgeStarted = true;
        launch(1);
      }
    }, HEDGE_DELAY_MS);
  });

  return { text, emitted: emittedAny };
}

function formatProviderErrors(failures: Array<{ label: string; err: unknown }>): Error {
  const cleanMsg = (label: string, err: unknown): string => {
    const raw = err instanceof Error ? err.message : String(err || 'Request failed');
    if (/doesn't have any credits|purchase those on https:\/\/console\.x\.ai|insufficient_quota/i.test(raw)) {
      return `${label}: xAI account has no credits. Add a free GROQ_API_KEY or GEMINI_API_KEY (and redeploy Vercel).`;
    }
    return `${label}: ${raw}`;
  };

  const parts = failures.map((f) => cleanMsg(f.label, f.err));
  const combined = new Error(parts.join(' | ')) as Error & { statusCode?: number };
  combined.statusCode = 503;
  return combined;
}

export async function streamGroceryAssistant(params: {
  message: string;
  history: AssistantTurn[];
  products: ProductRecord[];
  stores?: StoreRecord[];
  coupons?: CouponRecord[];
  reviews?: ReviewRecord[];
  cartItems?: AssistantCartItemSummary[];
  userContext?: AssistantUserContext;
  signal?: AbortSignal;
  onTextDelta: (chunk: string) => void;
}): Promise<GroceryAssistantResult> {
  const providers = getAiProviderConfigs();
  if (providers.length === 0) {
    const err = new Error(
      'AI assistant is not configured. Please set GROQ_API_KEY, GEMINI_API_KEY, or GROK_API_KEY in your server environment variables.'
    ) as Error & { statusCode?: number };
    err.statusCode = 503;
    throw err;
  }

  const { systemInstruction, prompt, sig } = buildAssistantContext(params);
  const normKey = normalizeQueryKey(params.message);
  const hasCart = Boolean(params.cartItems && params.cartItems.length > 0);
  const isPersonal = PERSONAL_QUERY_RE.test(params.message);

  // Cache key: shared for non-personal first-turn queries with empty cart; strictly user-isolated otherwise.
  let cacheKey = '';
  if (params.history.length === 0) {
    if (!hasCart && !isPersonal) {
      cacheKey = `pub|${sig}|${normKey}`;
    } else if (params.userContext) {
      const u = params.userContext;
      const ordSig = u.recentOrders
        .map((o) => `${o.orderNumber}:${o.orderStatus}:${o.paymentStatus}`)
        .join(',');
      const cartSig = (params.cartItems ?? []).map((i) => `${i.name}:${i.quantity}`).join(',');
      cacheKey = `usr|${u.email || u.name}|${u.role}|${ordSig}|${cartSig}|${sig}|${normKey}`;
    } else if (hasCart) {
      const cartSig = (params.cartItems ?? []).map((i) => `${i.name}:${i.quantity}`).join(',');
      cacheKey = `guestcart|${cartSig}|${sig}|${normKey}`;
    }
  }

  if (cacheKey) {
    const hit = getCachedReply(cacheKey);
    if (hit) {
      params.onTextDelta(hit.reply);
      return hit;
    }
  }

  let finalReply = '';
  const failures: Array<{ label: string; err: unknown }> = [];
  for (const provider of providers) {
    if (params.signal?.aborted) break;
    try {
      const attempt = await runHedgedProviderStream(
        provider,
        prompt,
        systemInstruction,
        params.signal,
        params.onTextDelta
      );
      finalReply = attempt.text;
      if (finalReply || params.signal?.aborted) {
        break;
      }
    } catch (err) {
      failures.push({ label: provider.label, err });
    }
  }

  if (failures.length > 0 && !finalReply && !params.signal?.aborted) {
    throw formatProviderErrors(failures);
  }

  if (params.signal?.aborted && !finalReply) {
    return { reply: '', suggestedProductIds: [], followUpPrompts: [] };
  }

  const result: GroceryAssistantResult = {
    reply: finalReply,
    suggestedProductIds: inferTopProductFromText(finalReply, params.products),
    followUpPrompts: buildInstantFollowUps({
      message: params.message,
      reply: finalReply,
      cartItems: params.cartItems,
      userContext: params.userContext,
    }),
  };

  if (cacheKey && finalReply) {
    setCachedReply(cacheKey, result);
  }
  return result;
}

const PREWARM_PROMPTS = [
  'Active coupons right now?',
  'Fastest delivery store?',
  'Free delivery fee info?',
  'Plan a $35 breakfast basket',
  'Top deals today?',
  'Suggest a healthy dinner under $25',
  'Best budget basket for $45?',
];

/** Quietly warms the TLS socket and common starter-chip cache entries after boot. */
export function prewarmAssistantCache(params: {
  products: ProductRecord[];
  stores?: StoreRecord[];
  coupons?: CouponRecord[];
  reviews?: ReviewRecord[];
}): void {
  if (!isAiAssistantConfigured()) return;
  void Promise.allSettled(
    PREWARM_PROMPTS.map((message) =>
      streamGroceryAssistant({
        message,
        history: [],
        products: params.products,
        stores: params.stores,
        coupons: params.coupons,
        reviews: params.reviews,
        onTextDelta: () => {},
      })
    )
  );
}

/** Non-streaming helper sharing the same fast Groq / Gemini / Grok (xAI) backend. */
export async function runGroceryAssistant(params: {
  message: string;
  history: AssistantTurn[];
  products: ProductRecord[];
  stores?: StoreRecord[];
  coupons?: CouponRecord[];
  reviews?: ReviewRecord[];
  cartItems?: AssistantCartItemSummary[];
  userContext?: AssistantUserContext;
}): Promise<GroceryAssistantResult> {
  let reply = '';
  const res = await streamGroceryAssistant({
    ...params,
    onTextDelta: (chunk) => {
      reply += chunk;
    },
  });
  return {
    ...res,
    reply: res.reply || reply.trim(),
  };
}

// ---------------------------------------------------------------------------
// 3. Dashboard Analytics & Catalog Query Helpers
// ---------------------------------------------------------------------------

export interface AdminOverviewStats {
  totalCustomers: number;
  totalStoreManagers: number;
  totalStores: number;
  totalProducts: number;
  totalOrders: number;
  pendingOrders: number;
  deliveredOrders: number;
  totalRevenue: number;
}

export interface ManagerOverviewStats {
  totalProducts: number;
  availableProducts: number;
  lowStockProducts: number;
  outOfStockProducts: number;
  totalOrders: number;
  pendingOrders: number;
  completedOrders: number;
  totalSales: number;
}

export interface CustomerOverviewStats {
  totalOrders: number;
  pendingOrders: number;
  completedOrders: number;
  cancelledOrders: number;
  totalSpent: number;
}

export interface SalesChartPoint {
  label: string;
  revenue: number;
  orders: number;
}

export interface CategoryBreakdownPoint {
  category: string;
  count: number;
  revenue: number;
}

export function aggregateAdminOverview(params: {
  users: UserRecord[];
  stores: StoreRecord[];
  products: ProductRecord[];
  orders: OrderRecord[];
  transactions: TransactionRecord[];
}): AdminOverviewStats {
  const userCounts = params.users.reduce(
    (acc, user) => {
      if (user.role === 'customer') acc.customers += 1;
      if (user.role === 'manager') acc.managers += 1;
      return acc;
    },
    { customers: 0, managers: 0 }
  );

  const orderCounts = params.orders.reduce(
    (acc, order) => {
      acc.total += 1;
      if (order.orderStatus === 'Pending') acc.pending += 1;
      if (order.orderStatus === 'Delivered') acc.delivered += 1;
      return acc;
    },
    { total: 0, pending: 0, delivered: 0 }
  );

  const totalRevenue = params.transactions
    .filter((t) => t.paymentStatus === 'Paid')
    .reduce((sum, t) => sum + t.amount, 0);

  return {
    totalCustomers: userCounts.customers,
    totalStoreManagers: userCounts.managers,
    totalStores: params.stores.length,
    totalProducts: params.products.length,
    totalOrders: orderCounts.total,
    pendingOrders: orderCounts.pending,
    deliveredOrders: orderCounts.delivered,
    totalRevenue: Math.round(totalRevenue * 100) / 100,
  };
}

export function aggregateManagerOverview(params: {
  storeId: string;
  products: ProductRecord[];
  orders: OrderRecord[];
}): ManagerOverviewStats {
  const storeProducts = params.products.filter((p) => p.storeId === params.storeId);
  const storeOrders = params.orders.filter((o) => o.storeId === params.storeId);

  const inventoryStats = storeProducts.reduce(
    (acc, p) => {
      if (p.stock > 0) acc.available += 1;
      if (p.stock > 0 && p.stock <= 8) acc.lowStock += 1;
      if (p.stock <= 0) acc.outOfStock += 1;
      return acc;
    },
    { available: 0, lowStock: 0, outOfStock: 0 }
  );

  const orderStats = storeOrders.reduce(
    (acc, o) => {
      if (o.orderStatus === 'Pending') acc.pending += 1;
      if (o.orderStatus === 'Delivered') acc.completed += 1;
      if (o.orderStatus !== 'Cancelled' && (o.paymentStatus === 'Paid' || o.orderStatus === 'Delivered')) {
        acc.sales += o.totalAmount;
      }
      return acc;
    },
    { pending: 0, completed: 0, sales: 0 }
  );

  return {
    totalProducts: storeProducts.length,
    availableProducts: inventoryStats.available,
    lowStockProducts: inventoryStats.lowStock,
    outOfStockProducts: inventoryStats.outOfStock,
    totalOrders: storeOrders.length,
    pendingOrders: orderStats.pending,
    completedOrders: orderStats.completed,
    totalSales: Math.round(orderStats.sales * 100) / 100,
  };
}

export function aggregateCustomerOverview(params: {
  customerId: string;
  orders: OrderRecord[];
}): CustomerOverviewStats {
  const mine = params.orders.filter((o) => o.customerId === params.customerId);
  const stats = mine.reduce(
    (acc, o) => {
      if (
        o.orderStatus === 'Pending' ||
        o.orderStatus === 'Confirmed' ||
        o.orderStatus === 'Processing' ||
        o.orderStatus === 'Ready for Delivery' ||
        o.orderStatus === 'Out for Delivery'
      ) {
        acc.pending += 1;
      }
      if (o.orderStatus === 'Delivered') acc.completed += 1;
      if (o.orderStatus === 'Cancelled') acc.cancelled += 1;
      if (o.orderStatus !== 'Cancelled') acc.spent += o.totalAmount;
      return acc;
    },
    { pending: 0, completed: 0, cancelled: 0, spent: 0 }
  );

  return {
    totalOrders: mine.length,
    pendingOrders: stats.pending,
    completedOrders: stats.completed,
    cancelledOrders: stats.cancelled,
    totalSpent: Math.round(stats.spent * 100) / 100,
  };
}

export function aggregateSalesTrend(orders: OrderRecord[], storeId?: string): SalesChartPoint[] {
  const filtered = storeId
    ? orders.filter((o) => o.storeId === storeId && o.orderStatus !== 'Cancelled')
    : orders.filter((o) => o.orderStatus !== 'Cancelled');

  const byDay = new Map<string, { revenue: number; orders: number }>();
  for (const order of filtered) {
    const sortKey = new Date(order.createdAt).toISOString().slice(0, 10);
    const entry = byDay.get(sortKey) ?? { revenue: 0, orders: 0 };
    entry.revenue = Math.round((entry.revenue + order.totalAmount) * 100) / 100;
    entry.orders += 1;
    byDay.set(sortKey, entry);
  }

  return Array.from(byDay.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([key, v]) => ({
      label: new Date(key + 'T00:00:00Z').toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        timeZone: 'UTC',
      }),
      revenue: v.revenue,
      orders: v.orders,
    }));
}

export function aggregateCategoryBreakdown(products: ProductRecord[]): CategoryBreakdownPoint[] {
  const map = new Map<string, CategoryBreakdownPoint>();
  for (const p of products) {
    const current = map.get(p.category) ?? { category: p.category, count: 0, revenue: 0 };
    current.count += 1;
    current.revenue = Math.round((current.revenue + (p.discountedPrice ?? p.regularPrice)) * 100) / 100;
    map.set(p.category, current);
  }
  return Array.from(map.values()).sort((a, b) => b.count - a.count);
}

export interface ProductQueryParams {
  search?: string;
  category?: string;
  storeId?: string;
  inStockOnly?: boolean;
  discountedOnly?: boolean;
  minPrice?: number;
  maxPrice?: number;
  sort?: 'featured' | 'price-asc' | 'price-desc' | 'discount-desc';
  page?: number;
  limit?: number;
}

export function filterAndPaginateProducts(
  products: ProductRecord[],
  query: ProductQueryParams
): {
  items: ProductRecord[];
  total: number;
  page: number;
  limit: number;
  totalPages: number;
  categories: string[];
} {
  const categories = Array.from(new Set(products.map((p) => p.category))).sort();
  let list = [...products];

  if (query.search && query.search.trim()) {
    const q = query.search.trim().toLowerCase();
    list = list.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.storeName.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q)
    );
  }

  if (query.category && query.category !== 'All') {
    list = list.filter((p) => p.category === query.category);
  }

  if (query.storeId && query.storeId !== 'All') {
    list = list.filter((p) => p.storeId === query.storeId);
  }

  if (query.inStockOnly) {
    list = list.filter((p) => p.stock > 0);
  }

  if (query.discountedOnly) {
    list = list.filter((p) => p.discountedPrice !== null && p.discountedPrice < p.regularPrice);
  }

  if (typeof query.minPrice === 'number' && !Number.isNaN(query.minPrice)) {
    list = list.filter((p) => (p.discountedPrice ?? p.regularPrice) >= query.minPrice!);
  }

  if (typeof query.maxPrice === 'number' && !Number.isNaN(query.maxPrice)) {
    list = list.filter((p) => (p.discountedPrice ?? p.regularPrice) <= query.maxPrice!);
  }

  switch (query.sort) {
    case 'price-asc':
      list.sort((a, b) => (a.discountedPrice ?? a.regularPrice) - (b.discountedPrice ?? b.regularPrice));
      break;
    case 'price-desc':
      list.sort((a, b) => (b.discountedPrice ?? b.regularPrice) - (a.discountedPrice ?? a.regularPrice));
      break;
    case 'discount-desc': {
      const pct = (p: ProductRecord) =>
        p.discountedPrice && p.discountedPrice < p.regularPrice
          ? (p.regularPrice - p.discountedPrice) / p.regularPrice
          : 0;
      list.sort((a, b) => pct(b) - pct(a));
      break;
    }
    default:
      list.sort((a, b) => Number(b.isFeatured) - Number(a.isFeatured));
  }

  const limit = Math.max(1, Math.min(48, query.limit ?? 8));
  const total = list.length;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const page = Math.max(1, Math.min(totalPages, query.page ?? 1));
  const start = (page - 1) * limit;
  const items = list.slice(start, start + limit);

  return { items, total, page, limit, totalPages, categories };
}
