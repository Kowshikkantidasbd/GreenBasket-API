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

import 'dotenv/config';
import crypto from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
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
    'http://127.0.0.1:5173',
    'https://green-basket-eight-omega.vercel.app',
    'https://greenbasket-api-xi.vercel.app',
  ]);

  const envUrls = [
    process.env.APP_URL,
    process.env.FRONTEND_URL,
    process.env.CLIENT_URL,
    process.env.BETTER_AUTH_URL,
    ...(process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',').map((s) => s.trim()) : []),
  ];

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

export function isAllowedOrigin(origin: string): boolean {
  const allowed = getAllowedOrigins();
  if (allowed.includes(origin)) {
    return true;
  }
  try {
    const parsed = new URL(origin);
    // Allow AI Studio & Vercel HTTPS preview/production subdomains
    if (
      parsed.protocol === 'https:' &&
      (parsed.hostname.endsWith('.run.app') ||
        (process.env.ALLOW_VERCEL_ORIGINS !== 'false' && parsed.hostname.endsWith('.vercel.app')))
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

export function createCorsMiddleware() {
  return cors({
    origin(requestOrigin, callback) {
      // Allow same-origin / server-to-server requests with no Origin header
      if (!requestOrigin) {
        callback(null, true);
        return;
      }
      if (isAllowedOrigin(requestOrigin)) {
        callback(null, true);
        return;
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

export function getAppBaseUrl(): string {
  const candidates = [
    process.env.APP_URL?.trim(),
    process.env.BETTER_AUTH_URL?.trim(),
    process.env.SERVER_URL?.trim(),
  ];
  for (const raw of candidates) {
    if (raw && raw !== 'MY_APP_URL') {
      return raw.replace(/\/+$/, '');
    }
  }
  const port = process.env.PORT || 3000;
  return `http://localhost:${port}`;
}

function getBetterAuthBaseUrl(): string {
  return getAppBaseUrl();
}

export function isGoogleOAuthConfigured(): boolean {
  const id = process.env.GOOGLE_CLIENT_ID?.trim() || '';
  const secret = process.env.GOOGLE_CLIENT_SECRET?.trim() || '';
  return Boolean(
    id &&
      secret &&
      !/^(OPTIONAL_|MY_)/i.test(id) &&
      !/^(OPTIONAL_|MY_)/i.test(secret)
  );
}

// ---------------------------------------------------------------------------
// 2b. Direct Google OAuth 2.0 (Authorization Code + PKCE + CSRF State)
// ---------------------------------------------------------------------------

export const OAUTH_STATE_COOKIE_NAME = 'oauth_state_nonce';
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_OAUTH_STATES = 500;

interface PendingGoogleState {
  nonceHash: string;
  codeVerifier: string;
  role: 'customer' | 'manager';
  redirectUri: string;
  expiresAt: number;
}

const oauthGlobal = globalThis as typeof globalThis & {
  __gbGoogleOAuthStates?: Map<string, PendingGoogleState>;
  __gbConsumedOAuthJtis?: Set<string>;
};
const pendingGoogleStates = (oauthGlobal.__gbGoogleOAuthStates ??= new Map());
const consumedOAuthJtis = (oauthGlobal.__gbConsumedOAuthJtis ??= new Set());

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function getRequestOrigin(req?: Request): string {
  if (req) {
    const proto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim() || req.protocol || 'http';
    const host = (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() || req.get('host');
    if (host) {
      try {
        const parsed = new URL(`${proto}://${host}`);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          return parsed.origin;
        }
      } catch {
        // Fallback below
      }
    }
  }
  return getAppBaseUrl();
}

export function getGoogleRedirectUri(req?: Request): string {
  const explicit = process.env.GOOGLE_REDIRECT_URI?.trim();
  if (explicit && explicit !== 'MY_APP_URL') {
    return explicit.replace(/\/+$/, '');
  }

  const candidateOrigin =
    (typeof req?.query?.origin === 'string' ? req.query.origin.trim() : '') ||
    (typeof req?.headers?.origin === 'string' ? req.headers.origin.trim() : '');
  if (candidateOrigin) {
    try {
      const parsed = new URL(candidateOrigin);
      if (
        (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
        isAllowedOrigin(parsed.origin)
      ) {
        return `${parsed.origin}/auth/callback`;
      }
    } catch {
      // Fall through to configured base URL
    }
  }

  const configured =
    process.env.APP_URL?.trim() ||
    process.env.BETTER_AUTH_URL?.trim() ||
    process.env.SERVER_URL?.trim();
  if (configured && configured !== 'MY_APP_URL') {
    return `${configured.replace(/\/+$/, '')}/auth/callback`;
  }
  return `${getRequestOrigin(req).replace(/\/+$/, '')}/auth/callback`;
}

export function createGoogleAuthUrl(
  role: 'customer' | 'manager' = 'customer',
  req?: Request
): {
  url: string;
  nonce: string;
  redirectUri: string;
} {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim() || '';
  const redirectUri = getGoogleRedirectUri(req);

  const now = Date.now();
  for (const [key, entry] of pendingGoogleStates.entries()) {
    if (entry.expiresAt <= now) pendingGoogleStates.delete(key);
  }
  while (pendingGoogleStates.size >= MAX_PENDING_OAUTH_STATES) {
    const oldestKey = pendingGoogleStates.keys().next().value;
    if (!oldestKey) break;
    pendingGoogleStates.delete(oldestKey);
  }

  const nonce = crypto.randomBytes(32).toString('hex');
  const nonceHash = sha256Hex(nonce);
  const jti = crypto.randomBytes(16).toString('hex');
  const codeVerifier = toBase64Url(crypto.randomBytes(32));
  const codeChallenge = toBase64Url(crypto.createHash('sha256').update(codeVerifier).digest());

  // Stateless signed `state` token so OAuth works reliably across serverless cold starts
  // and even if a browser drops cross-site/partitioned cookies on the popup redirect.
  const state = jwt.sign(
    {
      typ: 'gb_oauth_state_v2',
      jti,
      nh: nonceHash,
      cv: codeVerifier,
      role,
      ru: redirectUri,
    },
    getJwtSecret(),
    { expiresIn: '10m' }
  );

  pendingGoogleStates.set(state, {
    nonceHash,
    codeVerifier,
    role,
    redirectUri,
    expiresAt: now + OAUTH_STATE_TTL_MS,
  });

  const stateCookieValue = jwt.sign(
    {
      st: sha256Hex(state),
      nh: nonceHash,
      cv: codeVerifier,
      role,
      ru: redirectUri,
      typ: 'gb_oauth_state',
    },
    getJwtSecret(),
    { expiresIn: '10m' }
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    code_challenge_method: 'S256',
    code_challenge: codeChallenge,
    prompt: 'select_account',
  });

  return {
    url: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
    nonce: stateCookieValue,
    redirectUri,
  };
}

export function consumeGoogleOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined
): PendingGoogleState | null {
  if (!incomingState) return null;

  // 1. Verify signed v2 `state` token (self-contained + optional cookie binding)
  try {
    const decodedState = jwt.verify(incomingState, getJwtSecret()) as {
      typ?: string;
      jti?: string;
      nh?: string;
      cv?: string;
      role?: string;
      ru?: string;
    };
    if (
      decodedState?.typ === 'gb_oauth_state_v2' &&
      decodedState.jti &&
      decodedState.nh &&
      decodedState.cv &&
      decodedState.ru
    ) {
      if (consumedOAuthJtis.has(decodedState.jti)) {
        return null;
      }
      // Validate redirectUri origin is still allowed
      try {
        const parsedRu = new URL(decodedState.ru);
        if (!isAllowedOrigin(parsedRu.origin)) return null;
      } catch {
        return null;
      }

      // If the browser sent our state cookie, ensure it matches this exact OAuth request
      if (cookieNonce) {
        let cookieMatches = false;
        try {
          const decodedCookie = jwt.verify(cookieNonce, getJwtSecret()) as {
            typ?: string;
            st?: string;
            nh?: string;
          };
          if (decodedCookie?.typ === 'gb_oauth_state') {
            if (decodedCookie.nh && decodedCookie.nh === decodedState.nh) {
              cookieMatches = true;
            } else if (decodedCookie.st && decodedCookie.st === sha256Hex(incomingState)) {
              cookieMatches = true;
            }
          }
        } catch {
          // Check raw nonce fallback
          if (sha256Hex(cookieNonce) === decodedState.nh) {
            cookieMatches = true;
          }
        }
        if (!cookieMatches) return null;
      }

      if (consumedOAuthJtis.size >= 1000) {
        const oldest = consumedOAuthJtis.values().next().value;
        if (oldest) consumedOAuthJtis.delete(oldest);
      }
      consumedOAuthJtis.add(decodedState.jti);
      pendingGoogleStates.delete(incomingState);

      return {
        nonceHash: decodedState.nh,
        codeVerifier: decodedState.cv,
        role: decodedState.role === 'manager' ? 'manager' : 'customer',
        redirectUri: decodedState.ru,
        expiresAt: Date.now() + OAUTH_STATE_TTL_MS,
      };
    }
  } catch {
    // Fall through to legacy v1 state + cookie checks for in-flight logins
  }

  if (!cookieNonce) return null;

  // 2. Legacy: verify stateless signed JWT state cookie
  try {
    const decoded = jwt.verify(cookieNonce, getJwtSecret()) as {
      typ?: string;
      st?: string;
      cv?: string;
      role?: string;
      ru?: string;
    };
    if (decoded?.typ === 'gb_oauth_state' && decoded.st && decoded.cv && decoded.ru) {
      const expectedBuf = Buffer.from(decoded.st, 'utf8');
      const actualBuf = Buffer.from(sha256Hex(incomingState), 'utf8');
      if (expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        pendingGoogleStates.delete(incomingState);
        return {
          nonceHash: decoded.st,
          codeVerifier: decoded.cv,
          role: decoded.role === 'manager' ? 'manager' : 'customer',
          redirectUri: decoded.ru,
          expiresAt: Date.now() + OAUTH_STATE_TTL_MS,
        };
      }
      return null;
    }
  } catch {
    // Fall through to legacy in-memory map check for same-process cookies
  }

  // 3. Fallback: in-memory single-use map
  const entry = pendingGoogleStates.get(incomingState);
  if (!entry) return null;
  pendingGoogleStates.delete(incomingState); // Single-use
  if (entry.expiresAt <= Date.now()) return null;

  const expectedBuf = Buffer.from(entry.nonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return null;
  }
  return entry;
}

export async function exchangeGoogleCodeForProfile(params: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
}): Promise<{ name: string; email: string; photoUrl: string }> {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim() || '';
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim() || '';

  const tokenResp = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: clientId,
      client_secret: clientSecret,
      code: params.code,
      code_verifier: params.codeVerifier,
      redirect_uri: params.redirectUri,
    }),
  });

  const tokenData = (await tokenResp.json().catch(() => null)) as {
    access_token?: string;
    error?: string;
    error_description?: string;
  } | null;

  if (!tokenResp.ok || !tokenData?.access_token) {
    throw new Error(
      tokenData?.error_description || tokenData?.error || 'Google token exchange failed.'
    );
  }

  const profileResp = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });

  const profile = (await profileResp.json().catch(() => null)) as {
    name?: string;
    given_name?: string;
    email?: string;
    email_verified?: boolean;
    picture?: string;
  } | null;

  if (!profileResp.ok || !profile?.email) {
    throw new Error('Could not retrieve your verified Google profile.');
  }
  if (profile.email_verified === false) {
    throw new Error('Your Google account email is not verified.');
  }

  return {
    name: (profile.name || profile.given_name || profile.email.split('@')[0] || 'Google Shopper').trim(),
    email: profile.email.trim().toLowerCase(),
    photoUrl: typeof profile.picture === 'string' ? profile.picture.trim() : '',
  };
}

export function renderOAuthCallbackHtml(
  success: boolean,
  errorMessage?: string,
  targetOrigin?: string,
  token?: string
): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS', ...(token ? { token } : {}) }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Google sign-in failed.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  let safeTargetOrigin = '';
  if (targetOrigin) {
    try {
      const parsed = new URL(targetOrigin);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        safeTargetOrigin = parsed.origin;
      }
    } catch {
      safeTargetOrigin = '';
    }
  }
  const safeOriginJson = JSON.stringify(safeTargetOrigin).replace(/</g, '\\u003c');
  const statusText = success
    ? 'Google sign-in successful. Closing this window...'
    : 'Google sign-in could not be completed. You can close this window and try again.';

  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>GreenBasket Sign-In</title></head>
  <body style="font-family:system-ui,sans-serif;padding:2rem;text-align:center;color:#111827;background:#FAF9F6;">
    <script>
      (function () {
        var msg = ${safeJson};
        var configuredOrigin = ${safeOriginJson};
        var postOrigin = configuredOrigin || window.location.origin;
        var redirectBase = configuredOrigin || '';
        if (window.opener) {
          try {
            window.opener.postMessage(msg, postOrigin);
          } catch (e) {
            try { window.opener.postMessage(msg, window.location.origin); } catch (e2) {}
          }
          window.close();
        } else {
          window.location.href = redirectBase + (msg.type === 'OAUTH_AUTH_SUCCESS' ? '/dashboard' : '/login');
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}

export function parseCookieValue(cookieHeader: string | undefined, name: string): string | undefined {
  return parseCookies(cookieHeader)[name];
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
      secure: process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL),
      sameSite: process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL) ? 'none' : 'lax',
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
  const raw = process.env.JWT_SECRET?.trim();
  if (raw && !raw.startsWith('REPLACE_WITH_')) {
    return raw;
  }
  const fallback =
    process.env.BETTER_AUTH_SECRET?.trim() ||
    process.env.GOOGLE_CLIENT_SECRET?.trim() ||
    process.env.MONGODB_URI?.trim();
  if (fallback && !/^(REPLACE_WITH_|OPTIONAL_)/i.test(fallback)) {
    return sha256Hex(`greenbasket-jwt::${fallback}`);
  }
  return EPHEMERAL_JWT_SECRET;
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

export function shouldUseSecureCookie(req?: Request): boolean {
  if (process.env.NODE_ENV === 'production' || process.env.VERCEL) return true;
  if (!req) return false;
  const proto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim();
  return Boolean(req.secure || proto === 'https');
}

export function buildSessionCookieHeader(token: string, req?: Request): string {
  const attrs = shouldUseSecureCookie(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${7 * 24 * 3600}; ${attrs}`;
}

function isCrossSiteRequest(req?: Request): boolean {
  const origin = typeof req?.headers?.origin === 'string' ? req.headers.origin.trim() : '';
  if (!origin) return false;
  try {
    return new URL(origin).origin !== getRequestOrigin(req);
  } catch {
    return false;
  }
}

function getOAuthStateCookieAttrs(req?: Request): string {
  if (!shouldUseSecureCookie(req)) return 'HttpOnly; SameSite=Lax';
  return isCrossSiteRequest(req)
    ? 'HttpOnly; Secure; SameSite=None'
    : 'HttpOnly; Secure; SameSite=Lax';
}

export function buildOAuthStateCookieHeader(nonce: string, req?: Request): string {
  return `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(nonce)}; Path=/; Max-Age=600; ${getOAuthStateCookieAttrs(req)}`;
}

export function buildClearOAuthStateCookieHeader(req?: Request): string {
  return `${OAUTH_STATE_COOKIE_NAME}=; Path=/; Max-Age=0; ${getOAuthStateCookieAttrs(req)}`;
}

export function setSessionCookie(res: Response, token: string, req?: Request): void {
  res.setHeader('Set-Cookie', buildSessionCookieHeader(token, req));
}

export function clearSessionCookie(res: Response, req?: Request): void {
  const attrs = shouldUseSecureCookie(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; ${attrs}`);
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
