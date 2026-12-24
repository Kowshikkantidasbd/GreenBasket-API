import test from 'node:test';
import assert from 'node:assert/strict';
import {
  aggregateAdminOverview,
  aggregateCustomerOverview,
  aggregateManagerOverview,
  filterAndPaginateProducts,
  getAiProviderConfigs,
} from './services.js';
import {
  extractDbNameFromMongoCaseError,
  extractMongoDbNameFromUri,
  normalizeMongoUriCredentials,
  resolveExistingDbNameCase,
  type OrderRecord,
  type ProductRecord,
  type StoreRecord,
  type TransactionRecord,
  type UserRecord,
} from './db.js';

const sampleStores: StoreRecord[] = [
  {
    _id: 's1',
    name: 'Meadowbrook Farm',
    slug: 'meadowbrook-farm',
    neighborhood: 'North Valley',
    description: 'Organic produce',
    deliveryEta: '35-45 min',
    rating: 4.9,
    isActive: true,
  },
];

const sampleUsers: UserRecord[] = [
  {
    _id: 'u1',
    name: 'Cust',
    email: 'c@test.com',
    passwordHash: 'x',
    photoUrl: '',
    role: 'customer',
    isActive: true,
    createdAt: '2026-01-01T00:00:00Z',
  },
  {
    _id: 'u2',
    name: 'Mgr',
    email: 'm@test.com',
    passwordHash: 'x',
    photoUrl: '',
    role: 'manager',
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    isActive: true,
    createdAt: '2026-01-01T00:00:00Z',
  },
];

const sampleProducts: ProductRecord[] = [
  {
    _id: 'p1',
    name: 'Heirloom Tomatoes',
    category: 'Fresh Produce',
    description: 'Vine ripened',
    unit: '1 kg',
    regularPrice: 6.5,
    discountedPrice: 5.0,
    stock: 20,
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    imageUrl: '/x.jpg',
    isFeatured: true,
    createdAt: '2026-01-01T00:00:00Z',
  },
  {
    _id: 'p2',
    name: 'Baby Spinach',
    category: 'Fresh Produce',
    description: 'Crisp greens',
    unit: '250 g',
    regularPrice: 4.0,
    discountedPrice: null,
    stock: 5,
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    imageUrl: '/y.jpg',
    isFeatured: false,
    createdAt: '2026-01-01T00:00:00Z',
  },
  {
    _id: 'p3',
    name: 'Farmstead Butter',
    category: 'Dairy & Eggs',
    description: 'Cultured',
    unit: '250 g',
    regularPrice: 5.5,
    discountedPrice: null,
    stock: 0,
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    imageUrl: '/z.jpg',
    isFeatured: false,
    createdAt: '2026-01-01T00:00:00Z',
  },
];

const sampleOrders: OrderRecord[] = [
  {
    _id: 'o1',
    orderNumber: 'GB-1001',
    customerId: 'u1',
    customerName: 'Cust',
    customerEmail: 'c@test.com',
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    items: [],
    subtotal: 20,
    discountAmount: 0,
    deliveryCharge: 4.99,
    totalAmount: 24.99,
    paymentMethod: 'Stripe',
    paymentStatus: 'Paid',
    orderStatus: 'Delivered',
    transactionId: 'TXN-1',
    deliveryInfo: { customerName: 'Cust', contactNumber: '555', deliveryAddress: '123 St' },
    createdAt: '2026-05-01T10:00:00Z',
    updatedAt: '2026-05-01T11:00:00Z',
  },
  {
    _id: 'o2',
    orderNumber: 'GB-1002',
    customerId: 'u1',
    customerName: 'Cust',
    customerEmail: 'c@test.com',
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    items: [],
    subtotal: 10,
    discountAmount: 0,
    deliveryCharge: 4.99,
    totalAmount: 14.99,
    paymentMethod: 'COD',
    paymentStatus: 'Unpaid',
    orderStatus: 'Pending',
    transactionId: 'TXN-2',
    deliveryInfo: { customerName: 'Cust', contactNumber: '555', deliveryAddress: '123 St' },
    createdAt: '2026-05-02T10:00:00Z',
    updatedAt: '2026-05-02T10:00:00Z',
  },
];

const sampleTxns: TransactionRecord[] = [
  {
    _id: 't1',
    transactionId: 'TXN-1',
    orderId: 'o1',
    orderNumber: 'GB-1001',
    customerId: 'u1',
    customerName: 'Cust',
    storeId: 's1',
    storeName: 'Meadowbrook Farm',
    amount: 24.99,
    paymentMethod: 'Stripe',
    paymentStatus: 'Paid',
    createdAt: '2026-05-01T10:00:00Z',
  },
];

test('aggregateAdminOverview computes platform-wide KPIs', () => {
  const stats = aggregateAdminOverview({
    users: sampleUsers,
    stores: sampleStores,
    products: sampleProducts,
    orders: sampleOrders,
    transactions: sampleTxns,
  });
  assert.equal(stats.totalCustomers, 1);
  assert.equal(stats.totalStoreManagers, 1);
  assert.equal(stats.totalStores, 1);
  assert.equal(stats.totalProducts, 3);
  assert.equal(stats.totalOrders, 2);
  assert.equal(stats.pendingOrders, 1);
  assert.equal(stats.deliveredOrders, 1);
  assert.equal(stats.totalRevenue, 24.99);
});

test('aggregateManagerOverview computes store-scoped inventory and sales', () => {
  const stats = aggregateManagerOverview({
    storeId: 's1',
    products: sampleProducts,
    orders: sampleOrders,
  });
  assert.equal(stats.totalProducts, 3);
  assert.equal(stats.availableProducts, 2);
  assert.equal(stats.lowStockProducts, 1);
  assert.equal(stats.outOfStockProducts, 1);
  assert.equal(stats.totalOrders, 2);
  assert.equal(stats.pendingOrders, 1);
  assert.equal(stats.completedOrders, 1);
  assert.equal(stats.totalSales, 24.99);
});

test('aggregateCustomerOverview computes customer order status counts', () => {
  const stats = aggregateCustomerOverview({ customerId: 'u1', orders: sampleOrders });
  assert.equal(stats.totalOrders, 2);
  assert.equal(stats.pendingOrders, 1);
  assert.equal(stats.completedOrders, 1);
  assert.equal(stats.cancelledOrders, 0);
});

test('filterAndPaginateProducts filters by search, category, and paginates accurately', () => {
  const res = filterAndPaginateProducts(sampleProducts, {
    category: 'Fresh Produce',
    page: 1,
    limit: 1,
  });
  assert.equal(res.total, 2);
  assert.equal(res.totalPages, 2);
  assert.equal(res.items.length, 1);
});

test('resolveExistingDbNameCase matches existing MongoDB database casing', () => {
  assert.equal(resolveExistingDbNameCase('GreenBasket', ['admin', 'local', 'greenbasket']), 'greenbasket');
  assert.equal(resolveExistingDbNameCase('greenbasket', ['admin', 'GreenBasket']), 'GreenBasket');
  assert.equal(resolveExistingDbNameCase('greenbasket', ['admin', 'otherdb']), 'greenbasket');
});

test('extractDbNameFromMongoCaseError parses existing DB name from Atlas error message', () => {
  const err = new Error('db already exists with different case already have: [greenbasket] trying to create [GreenBasket]');
  assert.equal(extractDbNameFromMongoCaseError(err), 'greenbasket');
  assert.equal(extractDbNameFromMongoCaseError(new Error('unrelated error')), null);
});

test('normalizeMongoUriCredentials encodes special characters without double-encoding', () => {
  assert.equal(
    normalizeMongoUriCredentials('mongodb+srv://user:p@ss#1@cluster.mongodb.net/greenbasket'),
    'mongodb+srv://user:p%40ss%231@cluster.mongodb.net/greenbasket'
  );
  assert.equal(
    normalizeMongoUriCredentials('mongodb+srv://user:p%40ss@cluster.mongodb.net/greenbasket'),
    'mongodb+srv://user:p%40ss@cluster.mongodb.net/greenbasket'
  );
  assert.equal(
    extractMongoDbNameFromUri('mongodb+srv://user:pass@cluster.mongodb.net/GreenBasket?retryWrites=true'),
    'GreenBasket'
  );
});

test('getAiProviderConfigs prioritizes Groq and Gemini ahead of Grok fallback', () => {
  const keys = ['GROQ_API_KEY', 'GEMINI_API_KEY', 'GROK_API_KEY', 'XAI_API_KEY'] as const;
  const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    process.env.GROQ_API_KEY = 'gsk_test_123';
    process.env.GEMINI_API_KEY = 'AIzaTest123';
    process.env.GROK_API_KEY = 'xai-test-123';
    delete process.env.XAI_API_KEY;

    const list = getAiProviderConfigs();
    assert.deepEqual(
      list.map((c) => c.provider),
      ['groq', 'gemini', 'grok']
    );

    delete process.env.GROQ_API_KEY;
    process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY';
    assert.deepEqual(
      getAiProviderConfigs().map((c) => c.provider),
      ['grok']
    );

    // Prefix routing: keys pasted into another variable are routed by prefix (gsk_, AIza, xai-)
    process.env.GROK_API_KEY = 'gsk_misplaced_groq_key';
    process.env.GROQ_API_KEY = 'AIzaMisplacedGeminiKey';
    delete process.env.GEMINI_API_KEY;
    const routed = getAiProviderConfigs();
    assert.deepEqual(
      routed.map((c) => c.provider),
      ['groq', 'gemini']
    );
    assert.match(routed[1].endpoint, /gemini-3\.5-flash-lite:streamGenerateContent\?alt=sse$/);
  } finally {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
  }
});

