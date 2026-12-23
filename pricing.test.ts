import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateOrderTotals,
  formatCurrency,
  getEffectiveUnitPrice,
  roundCurrency,
  validateCoupon,
  validatePassword,
} from './pricing.js';

test('roundCurrency and formatCurrency normalize floating point totals', () => {
  assert.equal(roundCurrency(10.005), 10.01);
  assert.equal(formatCurrency(12.5), '$12.50');
});

test('getEffectiveUnitPrice applies valid discounts only', () => {
  assert.equal(getEffectiveUnitPrice({ regularPrice: 12, discountedPrice: 9.5 }), 9.5);
  assert.equal(getEffectiveUnitPrice({ regularPrice: 12, discountedPrice: null }), 12);
  assert.equal(getEffectiveUnitPrice({ regularPrice: 12, discountedPrice: 15 }), 12);
  assert.equal(getEffectiveUnitPrice({ regularPrice: 12, discountedPrice: 0 }), 12);
});

test('validateCoupon checks active flag, expiry, usage limits, and min order', () => {
  const baseCoupon = {
    _id: 'c_test',
    code: 'GREEN10',
    discountPercent: 10,
    minOrderAmount: 20,
    maxUses: 10,
    usedCount: 2,
    expiresAt: '2029-01-01T00:00:00.000Z',
    isActive: true,
    createdAt: '2026-01-01T00:00:00.000Z',
  };
  const now = new Date('2026-06-01T00:00:00.000Z');

  assert.equal(validateCoupon(baseCoupon, 30, now).valid, true);
  assert.equal(validateCoupon(baseCoupon, 30, now).discountAmount, 3);
  assert.equal(validateCoupon(baseCoupon, 10, now).valid, false);
  assert.equal(validateCoupon({ ...baseCoupon, isActive: false }, 30, now).valid, false);
  assert.equal(validateCoupon({ ...baseCoupon, usedCount: 10 }, 30, now).valid, false);
  assert.equal(validateCoupon({ ...baseCoupon, expiresAt: '2020-01-01T00:00:00.000Z' }, 30, now).valid, false);
});

test('calculateOrderTotals computes savings, coupons, and free delivery threshold', () => {
  const below = calculateOrderTotals({
    items: [{ regularPrice: 10, unitPrice: 8, quantity: 2 }],
  });
  assert.equal(below.subtotal, 16);
  assert.equal(below.productSavings, 4);
  assert.equal(below.deliveryCharge, 4.99);
  assert.equal(below.finalPayable, 20.99);

  const above = calculateOrderTotals({
    items: [{ regularPrice: 25, unitPrice: 25, quantity: 2 }],
  });
  assert.equal(above.deliveryCharge, 0);
  assert.equal(above.finalPayable, 50);
});

test('validatePassword rejects weak passwords and accepts valid ones', () => {
  assert.equal(validatePassword('Green1').valid, true);
  assert.equal(validatePassword('green1').valid, false);
  assert.equal(validatePassword('GREEN1').valid, false);
  assert.equal(validatePassword('Gr1').valid, false);
});
