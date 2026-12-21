/**
 * Authentication, CORS, BetterAuth & Role-Based Access Control (RBAC)
 *
 * Consolidated security module handling:
 * 1. Explicit credentialed CORS allowlist (no wildcard `*` on authenticated routes).
 * 2. Optional BetterAuth & Google OAuth configuration (`/api/better-auth`).
 * 3. Password hashing & timing-safe verification (`crypto.scryptSync`).
 * 4. 7-day JWT session tokens (HttpOnly `SameSite=None; Partitioned` cookie or Bearer header).
 * 5. Lightweight CSRF origin/custom-header check for cookie-authenticated mutations.
 * 6. Express middleware (`attachOptionalUser`, `requireAuth`, `requireRole`).
 */

import crypto from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import 'dotenv/config';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { fromNodeHeaders } from 'better-auth/node';
import type { NextFunction, Request, Response } from 'express';
import { generateId, getDb, saveDb, toPublicUser, type PublicUser, type UserRole } from './db.ts';

// ---------------------------------------------------------------------------
// 1. CORS Allowlist Middleware
// ---------------------------------------------------------------------------

export function getAllowedOrigins(): string[] {
  const origins = new Set<string>([
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5173',
  ]);

  const envUrls = [
    process.env.APP_URL,
    process.env.FRONTEND_URL,
    process.env.CLIENT_URL,
    process.env.BETTER_AUTH_URL,
  ];

  origins.add('http://127.0.0.1:5173');

  for (const raw of envUrls) {
    if (!raw || raw === 'MY_APP_URL') continue;
    try {
      const parsed = new URL(raw);
      origins.add(parsed.origin);
    } catch {
      // Ignore malformed env value
    }
  }

  return Array.from(origins);
}

export function createCorsMiddleware() {
  const allowed = getAllowedOrigins();
  return cors({
    origin(requestOrigin, callback) {
      // Allow same-origin / server-to-server requests with no Origin header
      if (!requestOrigin) {
        callback(null, true);
        return;
      }
      if (allowed.includes(requestOrigin)) {
        callback(null, true);
        return;
      }
      try {
        const parsed = new URL(requestOrigin);
        // Allow AI Studio preview subdomains over HTTPS
        if (parsed.protocol === 'https:' && parsed.hostname.endsWith('.run.app')) {
          callback(null, true);
          return;
        }
      } catch {
        // Fall through to reject
      }
      callback(new Error('Origin not allowed by CORS policy'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  });
}

// ---------------------------------------------------------------------------
// 2. BetterAuth & Optional Google OAuth Setup
// ---------------------------------------------------------------------------

const EPHEMERAL_BETTER_AUTH_SECRET = crypto.randomBytes(32).toString('hex');

const betterAuthMemoryDb: Record<string, Array<Record<string, unknown>>> = {
  user: [],
  session: [],
  account: [],
  verification: [],
};

function getBetterAuthBaseUrl(): string {
  const appUrl = process.env.BETTER_AUTH_URL?.trim() || process.env.APP_URL?.trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    return appUrl.replace(/\/$/, '');
  }
  const port = process.env.PORT || 3000;
  return `http://localhost:${port}`;
}

export function isGoogleOAuthConfigured(): boolean {
  return Boolean(
    process.env.GOOGLE_CLIENT_ID?.trim() && process.env.GOOGLE_CLIENT_SECRET?.trim()
  );
}

export const auth = betterAuth({
  baseURL: getBetterAuthBaseUrl(),
  basePath: '/api/better-auth',
  secret: process.env.BETTER_AUTH_SECRET?.trim() || EPHEMERAL_BETTER_AUTH_SECRET,
  database: memoryAdapter(betterAuthMemoryDb),
  trustedOrigins: getAllowedOrigins(),
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 6,
  },
  ...(isGoogleOAuthConfigured()
    ? {
        socialProviders: {
          google: {
            clientId: process.env.GOOGLE_CLIENT_ID!.trim(),
            clientSecret: process.env.GOOGLE_CLIENT_SECRET!.trim(),
          },
        },
      }
    : {}),
  user: {
    additionalFields: {
      role: {
        type: 'string',
        defaultValue: 'customer',
      },
      storeId: {
        type: 'string',
        required: false,
      },
      storeName: {
        type: 'string',
        required: false,
      },
      isActive: {
        type: 'boolean',
        defaultValue: true,
      },
    },
  },
  advanced: {
    defaultCookieAttributes: {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
    },
  },
});

export async function getBetterAuthSession(headers: IncomingHttpHeaders) {
  try {
    return await auth.api.getSession({
      headers: fromNodeHeaders(headers),
    });
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3. Password Hashing & JWT Helpers
// ---------------------------------------------------------------------------

// Fallback signing secret used only when JWT_SECRET is not provided in the environment.
const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32).toString('hex');

function getJwtSecret(): string {
  return process.env.JWT_SECRET?.trim() || EPHEMERAL_JWT_SECRET;
}

export const SESSION_COOKIE_NAME = 'gb_session';

export interface AuthTokenPayload {
  sub: string;
  role: UserRole;
  email: string;
}

export interface AuthenticatedRequest extends Request {
  user?: PublicUser;
  _authResolved?: boolean;
  _authViaCookie?: boolean;
  _authHasAuth?: boolean;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, hex] = storedHash.split(':');
  if (!salt || !hex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(hex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function signAuthToken(user: PublicUser): string {
  const payload: AuthTokenPayload = {
    sub: user._id,
    role: user.role,
    email: user.email,
  };
  return jwt.sign(payload, getJwtSecret(), { expiresIn: '7d' });
}

export function verifyAuthToken(token: string): AuthTokenPayload | null {
  try {
    const decoded = jwt.verify(token, getJwtSecret()) as AuthTokenPayload;
    if (!decoded || !decoded.sub) return null;
    return decoded;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 4. Cookies, Token Extraction & CSRF Guard
// ---------------------------------------------------------------------------

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  if (!cookieHeader) return {};
  const result: Record<string, string> = {};
  for (const part of cookieHeader.split(';')) {
    const eqIndex = part.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const val = part.slice(eqIndex + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function shouldUseSecureCookie(req?: Request): boolean {
  if (process.env.NODE_ENV === 'production') return true;
  if (!req) return false;
  const proto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim();
  return req.secure || proto === 'https';
}

export function setSessionCookie(res: Response, token: string, req?: Request): void {
  const secure = shouldUseSecureCookie(req);
  const attrs = secure
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${7 * 24 * 3600}; ${attrs}`
  );
}

export function clearSessionCookie(res: Response, req?: Request): void {
  const secure = shouldUseSecureCookie(req);
  const attrs = secure
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; ${attrs}`
  );
}

function extractToken(req: Request): { token: string | null; viaCookie: boolean } {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return { token, viaCookie: false };
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  if (cookieToken) return { token: cookieToken, viaCookie: true };
  return { token: null, viaCookie: false };
}

/**
 * Rejects cross-site write requests sent with cookies unless they include
 * our custom header (`X-Requested-With: GreenBasket`) or come from the same host.
 */
function passesMutationCsrfCheck(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }
  const customHeader = req.headers['x-requested-with'];
  if (customHeader === 'GreenBasket') {
    return true;
  }
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === host) return true;
    } catch {
      return false;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// 5. Request User Resolution & Express Middleware
// ---------------------------------------------------------------------------

async function resolveUserFromRequest(
  req: AuthenticatedRequest
): Promise<{ user: PublicUser | null; viaCookie: boolean; hasAuth: boolean }> {
  if (req._authResolved) {
    return {
      user: req.user ?? null,
      viaCookie: Boolean(req._authViaCookie),
      hasAuth: Boolean(req._authHasAuth),
    };
  }

  const { token, viaCookie } = extractToken(req);
  const db = getDb();

  if (token) {
    const payload = verifyAuthToken(token);
    if (payload) {
      const found = db.users.find((u) => u._id === payload.sub);
      if (found && found.isActive) {
        const user = toPublicUser(found);
        req.user = user;
        req._authResolved = true;
        req._authViaCookie = viaCookie;
        req._authHasAuth = true;
        return { user, viaCookie, hasAuth: true };
      }
      if (found && !found.isActive) {
        req._authResolved = true;
        req._authViaCookie = viaCookie;
        req._authHasAuth = true;
        return { user: null, viaCookie, hasAuth: true };
      }
    }
  }

  // Only invoke BetterAuth session lookup if a BetterAuth cookie is actually present
  const cookieHeader = req.headers.cookie || '';
  if (cookieHeader.includes('better-auth')) {
    const baSession = await getBetterAuthSession(req.headers);
    if (baSession?.user?.email) {
      const email = baSession.user.email.toLowerCase();
      let appUser = db.users.find((u) => u.email.toLowerCase() === email);
      if (!appUser) {
        appUser = {
          _id: generateId('user_ba'),
          name: baSession.user.name || 'GreenBasket User',
          email,
          passwordHash: '',
          photoUrl: baSession.user.image || '',
          role: 'customer',
          isActive: true,
          createdAt: new Date().toISOString(),
        };
        db.users.push(appUser);
        saveDb(db);
      }
      req._authResolved = true;
      req._authViaCookie = true;
      req._authHasAuth = true;
      if (!appUser.isActive) {
        return { user: null, viaCookie: true, hasAuth: true };
      }
      const user = toPublicUser(appUser);
      req.user = user;
      return { user, viaCookie: true, hasAuth: true };
    }
  }

  req._authResolved = true;
  req._authViaCookie = false;
  req._authHasAuth = false;
  return { user: null, viaCookie: false, hasAuth: false };
}

export async function attachOptionalUser(
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await resolveUserFromRequest(req);
  } catch {
    // Ignore optional auth resolution errors
  }
  next();
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const resolved = await resolveUserFromRequest(req);
  if (!resolved.hasAuth) {
    res.status(401).json({ message: 'Authentication required. Please sign in.' });
    return;
  }
  if (resolved.viaCookie && !passesMutationCsrfCheck(req)) {
    res.status(403).json({ message: 'Request origin check failed.' });
    return;
  }
  if (!resolved.user) {
    res.status(403).json({ message: 'Session invalid or account deactivated.' });
    return;
  }
  req.user = resolved.user;
  next();
}

export function requireRole(...roles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }
    if (!roles.includes(req.user.role)) {
      res.status(403).json({ message: 'You do not have permission to access this resource.' });
      return;
    }
    next();
  };
}
