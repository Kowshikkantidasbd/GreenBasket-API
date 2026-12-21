/**
 * GreenBasket Backend Services (Payments, ImgBB Uploads, Gemini AI & Analytics)
 *
 * Consolidated helper module for:
 * 1. Callback URLs, ImgBB image uploads (`IMGBB_API_KEY`), and Stripe Checkout (`STRIPE_SECRET_KEY`).
 * 2. Gemini AI Grocery Shopping Assistant (`GEMINI_API_KEY`).
 * 3. Pure KPI, chart-series, and catalog filter/pagination helpers.
 *
 * No secret keys are ever returned to the browser.
 */

import type { Request } from 'express';
import Stripe from 'stripe';
import { GoogleGenAI } from '@google/genai';
import type {
  OrderRecord,
  ProductRecord,
  StoreRecord,
  TransactionRecord,
  UserRecord,
} from './db.ts';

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
// 2. Gemini AI Grocery Shopping Assistant
// ---------------------------------------------------------------------------

function getAiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

export interface AssistantTurn {
  role: 'user' | 'assistant';
  text: string;
}

export async function runGroceryAssistant(params: {
  message: string;
  history: AssistantTurn[];
  products: ProductRecord[];
}): Promise<{ reply: string; suggestedProductIds: string[] }> {
  const ai = getAiClient();
  if (!ai) {
    const err = new Error(
      'GEMINI_API_KEY is not configured. Please add your Gemini API key in Settings > Secrets.'
    ) as Error & { statusCode?: number };
    err.statusCode = 503;
    throw err;
  }

  const catalogSummary = params.products.map((p) => ({
    id: p._id,
    name: p.name,
    category: p.category,
    store: p.storeName,
    unit: p.unit,
    regularPrice: p.regularPrice,
    discountedPrice: p.discountedPrice,
    stock: p.stock,
    status: p.stock <= 0 ? 'Out of Stock' : p.stock <= 8 ? 'Low Stock' : 'In Stock',
  }));

  const systemInstruction = [
    'You are the GreenBasket Smart Grocery Shopping Assistant.',
    'Help customers with grocery questions, meal-based ingredient lists, weekly shopping plans, product unit/quantity explanations, and recommending in-stock alternatives when an item is out of stock.',
    'Always ground product recommendations in the live GreenBasket catalog JSON provided below. Mention exact store names, units, and prices.',
    'Be warm, concise, and practical. Format suggestions cleanly with short bullet points.',
    `Live GreenBasket Catalog: ${JSON.stringify(catalogSummary)}`,
  ].join('\n');

  const recentContext = params.history
    .slice(-6)
    .map((h) => `${h.role === 'user' ? 'Customer' : 'Assistant'}: ${h.text}`)
    .join('\n');

  const prompt = recentContext
    ? `${recentContext}\nCustomer: ${params.message}`
    : params.message;

  const interaction = await ai.interactions.create({
    model: 'gemini-4-hydrogen',
    input: prompt,
    system_instruction: systemInstruction,
    generation_config: {
      thinking_level: 'low',
    },
    store: false,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          reply: {
            type: 'string',
            description: 'Helpful, concise grocery assistant response grounded in the catalog.',
          },
          suggestedProductIds: {
            type: 'array',
            items: { type: 'string' },
            description: 'Up to 4 product IDs from the live catalog that best match the request.',
          },
        },
        required: ['reply', 'suggestedProductIds'],
      },
    },
  });

  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error('Empty response received from Gemini AI.');
  }

  const parsed = JSON.parse(rawText) as { reply?: string; suggestedProductIds?: string[] };
  const validIds = new Set(params.products.map((p) => p._id));
  const suggestedProductIds = Array.isArray(parsed.suggestedProductIds)
    ? parsed.suggestedProductIds.filter((id) => validIds.has(id)).slice(0, 4)
    : [];

  return {
    reply: parsed.reply || rawText,
    suggestedProductIds,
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
