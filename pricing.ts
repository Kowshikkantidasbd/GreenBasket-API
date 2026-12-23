/**
 * Standalone Pricing, Coupon & Password Validation Helpers for Backend
 *
 * Kept self-contained inside `backend/` so the Express API can deploy
 * standalone on Vercel/Node without importing from `../frontend`.
 */

import type { CouponRecord, ProductRecord } from './db.js';

export const FREE_DELIVERY_THRESHOLD = 45;
export const STANDARD_DELIVERY_FEE = 4.99;

export function roundCurrency(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

export function formatCurrency(amount: number): string {
  return `$${roundCurrency(amount).toFixed(2)}`;
}

export function getEffectiveUnitPrice(
  product: Pick<ProductRecord, 'regularPrice' | 'discountedPrice'>
): number {
  if (
    typeof product.discountedPrice === 'number' &&
    product.discountedPrice > 0 &&
    product.discountedPrice < product.regularPrice
  ) {
    return roundCurrency(product.discountedPrice);
  }
  return roundCurrency(product.regularPrice);
}

export interface OrderCalculationInput {
  items: Array<{
    regularPrice: number;
    unitPrice: number;
    quantity: number;
  }>;
  coupon?: CouponRecord | null;
  now?: Date;
}

export interface OrderCalculationResult {
  regularSubtotal: number;
  subtotal: number;
  productSavings: number;
  couponDiscount: number;
  totalDiscount: number;
  deliveryCharge: number;
  finalPayable: number;
  totalQuantity: number;
  couponError?: string;
}

export function validateCoupon(
  coupon: CouponRecord | null | undefined,
  subtotal: number,
  now: Date = new Date()
): { valid: boolean; discountAmount: number; reason?: string } {
  if (!coupon) {
    return { valid: false, discountAmount: 0, reason: 'Coupon code not found.' };
  }
  if (!coupon.isActive) {
    return { valid: false, discountAmount: 0, reason: 'This coupon is currently inactive.' };
  }
  if (new Date(coupon.expiresAt).getTime() < now.getTime()) {
    return { valid: false, discountAmount: 0, reason: 'This coupon has expired.' };
  }
  if (coupon.usedCount >= coupon.maxUses) {
    return { valid: false, discountAmount: 0, reason: 'This coupon has reached its usage limit.' };
  }
  if (subtotal < coupon.minOrderAmount) {
    return {
      valid: false,
      discountAmount: 0,
      reason: `Minimum order of ${formatCurrency(coupon.minOrderAmount)} required for this coupon.`,
    };
  }
  const discountAmount = roundCurrency((subtotal * coupon.discountPercent) / 100);
  return { valid: true, discountAmount };
}

export function calculateOrderTotals(input: OrderCalculationInput): OrderCalculationResult {
  let regularSubtotal = 0;
  let subtotal = 0;
  let totalQuantity = 0;

  for (const item of input.items) {
    const qty = Math.max(0, Math.floor(item.quantity));
    regularSubtotal += item.regularPrice * qty;
    subtotal += item.unitPrice * qty;
    totalQuantity += qty;
  }

  regularSubtotal = roundCurrency(regularSubtotal);
  subtotal = roundCurrency(subtotal);
  const productSavings = roundCurrency(Math.max(0, regularSubtotal - subtotal));

  let couponDiscount = 0;
  let couponError: string | undefined;

  if (input.coupon) {
    const check = validateCoupon(input.coupon, subtotal, input.now);
    if (check.valid) {
      couponDiscount = check.discountAmount;
    } else {
      couponError = check.reason;
    }
  }

  const discountedSubtotal = roundCurrency(Math.max(0, subtotal - couponDiscount));
  const deliveryCharge =
    subtotal <= 0 ? 0 : discountedSubtotal >= FREE_DELIVERY_THRESHOLD ? 0 : STANDARD_DELIVERY_FEE;
  const totalDiscount = roundCurrency(productSavings + couponDiscount);
  const finalPayable = roundCurrency(discountedSubtotal + deliveryCharge);

  return {
    regularSubtotal,
    subtotal,
    productSavings,
    couponDiscount,
    totalDiscount,
    deliveryCharge,
    finalPayable,
    totalQuantity,
    couponError,
  };
}

export interface PasswordValidationResult {
  valid: boolean;
  errors: string[];
}

export function validatePassword(password: string): PasswordValidationResult {
  const errors: string[] = [];
  if (password.length < 6) {
    errors.push('Password must be at least 6 characters long.');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Password must contain at least one uppercase letter.');
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Password must contain at least one lowercase letter.');
  }
  return {
    valid: errors.length === 0,
    errors,
  };
}
