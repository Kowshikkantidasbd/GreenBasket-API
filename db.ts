/**
 * Database Types, Seed Data, Local JSON Store & MongoDB Sync
 *
 * Uses `backend/data/greenbasket.json` by default for instant zero-config startup.
 * When `MONGODB_URI` is set, data loads from MongoDB on startup and every
 * `saveDb()` call queues a safe background sync to MongoDB.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MongoClient, type Db, type AnyBulkWriteOperation } from 'mongodb';

// ---------------------------------------------------------------------------
// 1. Shared Data Models & Types
// ---------------------------------------------------------------------------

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
  photoUrl: string;
  coverPhotoUrl?: string;
  role: UserRole;
  storeId?: string;
  storeName?: string;
  isActive: boolean;
  phone?: string;
  address?: string;
  createdAt: string;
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

// ---------------------------------------------------------------------------
// 2. Optional MongoDB Persistence Adapter
// ---------------------------------------------------------------------------

let client: MongoClient | null = null;
let mongoDb: Db | null = null;
let syncQueue: Promise<void> = Promise.resolve();

interface CartDoc {
  _id: string;
  items: CartItem[];
}

export function isMongoConfigured(): boolean {
  return Boolean(process.env.MONGODB_URI?.trim());
}

export async function connectMongoAndLoad(
  seedFactory: () => DatabaseSchema
): Promise<DatabaseSchema | null> {
  const uri = process.env.MONGODB_URI?.trim();
  if (!uri) return null;

  const dbName = process.env.MONGODB_DB_NAME?.trim() || 'greenbasket';
  client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
  await client.connect();
  mongoDb = client.db(dbName);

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
  const db = mongoDb;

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
}

export function queueMongoSync(schema: DatabaseSchema): void {
  if (!mongoDb) return;
  const snapshot = structuredClone(schema);
  syncQueue = syncQueue
    .then(() => syncAllCollectionsToMongo(snapshot))
    .catch((err) => {
      console.warn('MongoDB background sync warning:', (err as Error).message);
    });
}

// ---------------------------------------------------------------------------
// 3. Local JSON Store & Seed Data
// ---------------------------------------------------------------------------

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
}

const BACKEND_DIR = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(BACKEND_DIR, 'data');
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

export function createInitialSeed(): DatabaseSchema {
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
      managerId: 'user_mgr_meadowbrook',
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
      managerId: 'user_mgr_valley',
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
      managerId: 'user_mgr_harbor',
      coverPhotoUrl: '/src/assets/images/hero_pantry_express_1797496520263.jpg',
      isActive: true,
    },
  ];

  const users: UserRecord[] = [
    {
      _id: 'user_mgr_meadowbrook',
      name: 'Nadia Rahman',
      email: 'meadowbrook.manager@greenbasket.app',
      passwordHash: '',
      photoUrl: '',
      role: 'manager',
      storeId: 'store_meadowbrook',
      storeName: 'Meadowbrook Farm',
      isActive: true,
      phone: '+1 (555) 234-8810',
      address: '42 Orchard Lane, North Valley',
      createdAt: daysAgoIso(30),
    },
    {
      _id: 'user_mgr_valley',
      name: 'Tariq Hasan',
      email: 'valley.manager@greenbasket.app',
      passwordHash: '',
      photoUrl: '',
      role: 'manager',
      storeId: 'store_valley',
      storeName: 'Valley Creamery & Bakery',
      isActive: true,
      phone: '+1 (555) 489-2204',
      address: '18 Millstone Ave, Old Mill District',
      createdAt: daysAgoIso(28),
    },
    {
      _id: 'user_mgr_harbor',
      name: 'Elena Brooks',
      email: 'harbor.manager@greenbasket.app',
      passwordHash: '',
      photoUrl: '',
      role: 'manager',
      storeId: 'store_harbor',
      storeName: 'Harbor Pantry & Organics',
      isActive: true,
      phone: '+1 (555) 774-9012',
      address: '90 Pier Walk, Harborfront',
      createdAt: daysAgoIso(25),
    },
    {
      _id: 'user_cust_demo',
      name: 'Amina Chowdhury',
      email: 'customer@greenbasket.app',
      passwordHash: '',
      photoUrl: '',
      role: 'customer',
      isActive: true,
      phone: '+1 (555) 301-4490',
      address: '214 Maplewood Terrace, Apt 4B',
      createdAt: daysAgoIso(20),
    },
  ];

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
  ];

  const orders: OrderRecord[] = [
    {
      _id: 'ord_1001',
      orderNumber: 'GB-2026-1001',
      customerId: 'user_cust_demo',
      customerName: 'Amina Chowdhury',
      customerEmail: 'customer@greenbasket.app',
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
      customerEmail: 'customer@greenbasket.app',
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
      customerEmail: 'customer@greenbasket.app',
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

function enrichCatalog(schema: DatabaseSchema): DatabaseSchema {
  const initialSeed = createInitialSeed();
  const seedProducts = new Map(initialSeed.products.map((p) => [p._id, p]));
  const seedStores = new Map(initialSeed.stores.map((s) => [s._id, s]));
  let mutated = false;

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

  if (mutated) {
    saveDb(schema);
  }
  return schema;
}

export async function initDb(): Promise<{ engine: 'mongodb' | 'local-json' }> {
  if (isMongoConfigured()) {
    try {
      const fromMongo = await connectMongoAndLoad(createInitialSeed);
      if (fromMongo) {
        activeEngine = 'mongodb';
        dbCache = enrichCatalog(fromMongo);
        console.log('GreenBasket connected to MongoDB persistence.');
        return { engine: 'mongodb' };
      }
    } catch (err) {
      console.warn(
        'MongoDB unavailable, falling back to local persistent JSON store:',
        (err as Error).message
      );
    }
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
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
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
  dbCache = createInitialSeed();
  saveDb(dbCache);
  return dbCache;
}

export function saveDb(db: DatabaseSchema): void {
  dbCache = db;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpFile, DATA_FILE);

  if (activeEngine === 'mongodb') {
    queueMongoSync(db);
  }
}

export function toPublicUser(user: UserRecord) {
  const { passwordHash: _ignored, ...rest } = user;
  return rest;
}

export function generateId(prefix: string): string {
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}
