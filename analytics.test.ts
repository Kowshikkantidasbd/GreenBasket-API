import test from 'node:test';
import assert from 'node:assert/strict';
import {
  aggregateAdminOverview,
  aggregateCustomerOverview,
  aggregateManagerOverview,
  filterAndPaginateProducts,
} from './services.ts';
import { consumeGoogleOAuthState, createGoogleAuthUrl, getGoogleRedirectUri, isAllowedOrigin } from './auth.ts';
import type { OrderRecord, ProductRecord, StoreRecord, TransactionRecord, UserRecord } from './db.ts';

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

test('getGoogleRedirectUri prefers explicit override, then allowed origin, then APP_URL fallback', () => {
  const prevRedirect = process.env.GOOGLE_REDIRECT_URI;
  const prevAppUrl = process.env.APP_URL;
  try {
    delete process.env.GOOGLE_REDIRECT_URI;
    process.env.APP_URL = 'https://greenbasket-api-xi.vercel.app';

    assert.equal(
      getGoogleRedirectUri({ query: { origin: 'https://green-basket-eight-omega.vercel.app' }, headers: {} } as never),
      'https://green-basket-eight-omega.vercel.app/auth/callback'
    );
    assert.equal(
      getGoogleRedirectUri({ query: { origin: 'http://localhost:3000' }, headers: {} } as never),
      'http://localhost:3000/auth/callback'
    );
    assert.equal(
      getGoogleRedirectUri({ query: { origin: 'https://evil.example.com' }, headers: {} } as never),
      'https://greenbasket-api-xi.vercel.app/auth/callback'
    );
    assert.equal(isAllowedOrigin('https://evil.example.com'), false);

    process.env.GOOGLE_REDIRECT_URI = 'https://custom.example.com/auth/callback/';
    assert.equal(
      getGoogleRedirectUri({ query: { origin: 'http://localhost:3000' }, headers: {} } as never),
      'https://custom.example.com/auth/callback'
    );
  } finally {
    if (prevRedirect === undefined) delete process.env.GOOGLE_REDIRECT_URI;
    else process.env.GOOGLE_REDIRECT_URI = prevRedirect;
    if (prevAppUrl === undefined) delete process.env.APP_URL;
    else process.env.APP_URL = prevAppUrl;
  }
});

test('consumeGoogleOAuthState verifies signed state with or without cookie and blocks replay or mismatch', () => {
  const prevSecret = process.env.JWT_SECRET;
  const prevClientId = process.env.GOOGLE_CLIENT_ID;
  try {
    process.env.JWT_SECRET = 'test_oauth_jwt_secret_123456';
    process.env.GOOGLE_CLIENT_ID = 'client-123.apps.googleusercontent.com';

    const first = createGoogleAuthUrl('customer', {
      query: { origin: 'https://green-basket-eight-omega.vercel.app' },
      headers: {},
    } as never);
    const firstState = new URL(first.url).searchParams.get('state') || undefined;

    // 1. Valid state + matching cookie succeeds once and blocks replay
    const ok1 = consumeGoogleOAuthState(firstState, first.nonce);
    assert.ok(ok1);
    assert.equal(ok1.role, 'customer');
    assert.equal(ok1.redirectUri, 'https://green-basket-eight-omega.vercel.app/auth/callback');
    assert.equal(consumeGoogleOAuthState(firstState, first.nonce), null);

    // 2. Valid state works even if browser strips cookie on cross-site/partitioned redirect
    const second = createGoogleAuthUrl('manager', {
      query: { origin: 'http://localhost:3000' },
      headers: {},
    } as never);
    const secondState = new URL(second.url).searchParams.get('state') || undefined;
    const okNoCookie = consumeGoogleOAuthState(secondState, undefined);
    assert.ok(okNoCookie);
    assert.equal(okNoCookie.role, 'manager');
    assert.equal(okNoCookie.redirectUri, 'http://localhost:3000/auth/callback');

    // 3. Mismatched cookie or tampered state is rejected
    const third = createGoogleAuthUrl('customer');
    const thirdState = new URL(third.url).searchParams.get('state') || undefined;
    assert.equal(consumeGoogleOAuthState(thirdState, second.nonce), null);
    assert.equal(consumeGoogleOAuthState(`${thirdState}tampered`, third.nonce), null);
  } finally {
    if (prevSecret === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = prevSecret;
    if (prevClientId === undefined) delete process.env.GOOGLE_CLIENT_ID;
    else process.env.GOOGLE_CLIENT_ID = prevClientId;
  }
});
