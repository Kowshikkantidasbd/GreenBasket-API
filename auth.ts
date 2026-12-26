import 'dotenv/config';
import crypto from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { fromNodeHeaders } from 'better-auth/node';
import type { NextFunction, Request, Response } from 'express';
import {
  findUserByEmailFromMongo,
  findUserByIdFromMongo,
  generateId,
  getDb,
  getStorageEngine,
  saveDb,
  toPublicUser,
  type PublicUser,
  type StoreRecord,
  type UserRecord,
  type UserRole,
} from './db.js';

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

export function isAllowedOrigin(requestOrigin: string | undefined): boolean {
  if (!requestOrigin) return false;
  const allowed = getAllowedOrigins();
  if (allowed.includes(requestOrigin)) return true;
  try {
    const parsed = new URL(requestOrigin);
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
      if (!requestOrigin || isAllowedOrigin(requestOrigin)) {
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

const EPHEMERAL_BETTER_AUTH_SECRET = crypto.randomBytes(32).toString('hex');

const betterAuthMemoryDb: Record<string, Array<Record<string, unknown>>> = {
  user: [],
  session: [],
  account: [],
  verification: [],
};

function cleanEnvValue(raw: string | undefined): string {
  const trimmed = raw?.trim() || '';
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function getAppBaseUrl(): string {
  const candidates = [
    cleanEnvValue(process.env.APP_URL),
    cleanEnvValue(process.env.BETTER_AUTH_URL),
    cleanEnvValue(process.env.SERVER_URL),
    process.env.VERCEL_PROJECT_PRODUCTION_URL
      ? `https://${cleanEnvValue(process.env.VERCEL_PROJECT_PRODUCTION_URL)}`
      : '',
    process.env.VERCEL_URL ? `https://${cleanEnvValue(process.env.VERCEL_URL)}` : '',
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
  const id = cleanEnvValue(process.env.GOOGLE_CLIENT_ID);
  const secret = cleanEnvValue(process.env.GOOGLE_CLIENT_SECRET);
  return Boolean(
    id &&
      secret &&
      !/^(OPTIONAL_|MY_)/i.test(id) &&
      !/^(OPTIONAL_|MY_)/i.test(secret)
  );
}

export const OAUTH_STATE_COOKIE_NAME = 'oauth_state_nonce';
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const MAX_USED_OAUTH_JTIS = 1000;

interface PendingGoogleState {
  nonceHash: string;
  codeVerifier: string;
  role: 'customer' | 'manager';
  mode: 'login' | 'register';
  redirectUri: string;
  openerOrigin: string;
  expiresAt: number;
}

interface EncodedOAuthState {
  j: string;
  n: string;
  v: string;
  r: 'customer' | 'manager';
  m?: 'login' | 'register';
  u: string;
  o: string;
  e: number;
}

const oauthGlobal = globalThis as typeof globalThis & {
  __gbUsedOAuthJtis?: Map<string, number>;
};
const usedOAuthJtis = (oauthGlobal.__gbUsedOAuthJtis ??= new Map());

function getOAuthStateKey(): Buffer {
  const seed =
    cleanEnvValue(process.env.JWT_SECRET) ||
    cleanEnvValue(process.env.BETTER_AUTH_SECRET) ||
    cleanEnvValue(process.env.GOOGLE_CLIENT_SECRET) ||
    EPHEMERAL_BETTER_AUTH_SECRET;
  return crypto.createHash('sha256').update(`gb-oauth-state:${seed}`, 'utf8').digest();
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

function encryptOAuthState(payload: EncodedOAuthState): string {
  const key = getOAuthStateKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return toBase64Url(Buffer.concat([iv, tag, ciphertext]));
}

function decryptOAuthState(token: string): EncodedOAuthState | null {
  try {
    const raw = fromBase64Url(token);
    if (raw.length < 29) return null;
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const ciphertext = raw.subarray(28);
    const key = getOAuthStateKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(json) as Partial<EncodedOAuthState>;
    if (
      !parsed ||
      typeof parsed.j !== 'string' ||
      typeof parsed.n !== 'string' ||
      typeof parsed.v !== 'string' ||
      (parsed.r !== 'customer' && parsed.r !== 'manager') ||
      typeof parsed.u !== 'string' ||
      typeof parsed.o !== 'string' ||
      typeof parsed.e !== 'number'
    ) {
      return null;
    }
    return parsed as EncodedOAuthState;
  } catch {
    return null;
  }
}

export function getGoogleRedirectUri(): string {
  return `${getAppBaseUrl()}/auth/callback`;
}

export function resolveSafeOpenerOrigin(rawOrigin: string | undefined): string {
  if (rawOrigin) {
    try {
      const origin = new URL(rawOrigin).origin;
      if (isAllowedOrigin(origin)) return origin;
    } catch {
      // Ignore invalid origin
    }
  }
  return getAppBaseUrl();
}

export function createGoogleAuthUrl(
  role: 'customer' | 'manager' = 'customer',
  openerOrigin?: string,
  mode: 'login' | 'register' = 'login'
): {
  url: string;
  nonce: string;
  redirectUri: string;
  openerOrigin: string;
} {
  const clientId = cleanEnvValue(process.env.GOOGLE_CLIENT_ID);
  const redirectUri = getGoogleRedirectUri();
  const safeOpenerOrigin = resolveSafeOpenerOrigin(openerOrigin);
  const safeMode: 'login' | 'register' = mode === 'register' ? 'register' : 'login';

  const now = Date.now();
  for (const [jti, exp] of usedOAuthJtis.entries()) {
    if (exp <= now) usedOAuthJtis.delete(jti);
  }

  const nonce = crypto.randomBytes(32).toString('hex');
  const codeVerifier = toBase64Url(crypto.randomBytes(32));
  const codeChallenge = toBase64Url(crypto.createHash('sha256').update(codeVerifier).digest());

  const state = encryptOAuthState({
    j: crypto.randomBytes(12).toString('hex'),
    n: sha256Hex(nonce),
    v: codeVerifier,
    r: role,
    m: safeMode,
    u: redirectUri,
    o: safeOpenerOrigin,
    e: now + OAUTH_STATE_TTL_MS,
  });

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
    nonce,
    redirectUri,
    openerOrigin: safeOpenerOrigin,
  };
}

export function consumeGoogleOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined
): PendingGoogleState | null {
  if (!incomingState || !cookieNonce) return null;
  const payload = decryptOAuthState(incomingState);
  if (!payload) return null;

  const now = Date.now();
  if (payload.e <= now) return null;
  if (usedOAuthJtis.has(payload.j)) return null;

  const expectedBuf = Buffer.from(payload.n, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return null;
  }

  while (usedOAuthJtis.size >= MAX_USED_OAUTH_JTIS) {
    const oldest = usedOAuthJtis.keys().next().value;
    if (!oldest) break;
    usedOAuthJtis.delete(oldest);
  }
  usedOAuthJtis.set(payload.j, payload.e);

  return {
    nonceHash: payload.n,
    codeVerifier: payload.v,
    role: payload.r,
    mode: payload.m === 'register' ? 'register' : 'login',
    redirectUri: payload.u,
    openerOrigin: payload.o,
    expiresAt: payload.e,
  };
}

export async function exchangeGoogleCodeForProfile(params: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
}): Promise<{ name: string; email: string; photoUrl: string }> {
  const clientId = cleanEnvValue(process.env.GOOGLE_CLIENT_ID);
  const clientSecret = cleanEnvValue(process.env.GOOGLE_CLIENT_SECRET);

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
  options?: {
    targetOrigin?: string;
    token?: string;
    user?: PublicUser;
  }
): string {
  const safeTargetOrigin = resolveSafeOpenerOrigin(options?.targetOrigin);
  const payload = success
    ? {
        type: 'OAUTH_AUTH_SUCCESS',
        ...(options?.token ? { token: options.token } : {}),
        ...(options?.user ? { user: options.user } : {}),
      }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Google sign-in failed.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const safeOriginJson = JSON.stringify(safeTargetOrigin).replace(/</g, '\\u003c');
  const statusText = success
    ? 'Google sign-in successful. Closing this window...'
    : errorMessage || 'Google sign-in could not be completed. You can close this window and try again.';

  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>GreenBasket Sign-In</title></head>
  <body style="font-family:system-ui,sans-serif;padding:2rem;text-align:center;color:#111827;background:#FAF9F6;">
    <script>
      (function () {
        var msg = ${safeJson};
        var targetOrigin = ${safeOriginJson};
        if (window.opener) {
          try {
            window.opener.postMessage(msg, targetOrigin);
          } catch (e) {
            try {
              window.opener.postMessage(msg, window.location.origin);
            } catch (e2) {}
          }
          window.close();
        } else {
          window.location.href = targetOrigin + (msg.type === 'OAUTH_AUTH_SUCCESS' ? '/dashboard' : '/login');
        }
      })();
    </script>
    <p>${statusText.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</p>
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
      secure: true,
      sameSite: 'none',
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

const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32).toString('hex');

let warnedEphemeralJwt = false;
function getJwtSecret(): string {
  const explicit = process.env.JWT_SECRET?.trim();
  if (explicit) return explicit;
  const fallbackBase =
    process.env.BETTER_AUTH_SECRET?.trim() || process.env.GOOGLE_CLIENT_SECRET?.trim();
  if (fallbackBase) {
    return crypto.createHmac('sha256', fallbackBase).update('greenbasket-jwt-v1').digest('hex');
  }
  if (!warnedEphemeralJwt && process.env.VERCEL) {
    warnedEphemeralJwt = true;
    console.warn('WARNING: Set JWT_SECRET in Vercel Backend env vars so login sessions stay valid across all serverless instances.');
  }
  return EPHEMERAL_JWT_SECRET;
}

export const SESSION_COOKIE_NAME = 'gb_session';

export interface AuthTokenPayload {
  sub: string;
  role: UserRole;
  email: string;
  name?: string;
  storeId?: string;
  storeName?: string;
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
    name: user.name,
    ...(user.storeId ? { storeId: user.storeId } : {}),
    ...(user.storeName ? { storeName: user.storeName } : {}),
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

export function signPasswordResetToken(email: string): string {
  return jwt.sign(
    { purpose: 'password-reset', email: email.trim().toLowerCase() },
    getJwtSecret(),
    { expiresIn: '10m' }
  );
}

export function verifyPasswordResetToken(token: string, expectedEmail: string): boolean {
  try {
    const decoded = jwt.verify(token, getJwtSecret()) as {
      purpose?: string;
      email?: string;
    };
    return Boolean(
      decoded &&
        decoded.purpose === 'password-reset' &&
        decoded.email &&
        decoded.email.toLowerCase() === expectedEmail.trim().toLowerCase()
    );
  } catch {
    return false;
  }
}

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

function isHttpsSessionContext(req?: Request): boolean {
  if (req) {
    const fwdProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0]?.trim().toLowerCase();
    if (fwdProto === 'https') return true;
    if (req.secure) return true;
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').toLowerCase();
    if (host.startsWith('localhost') || host.startsWith('127.0.0.1')) return false;
  }
  return getAppBaseUrl().startsWith('https://');
}

export function setSessionCookie(res: Response, token: string, req?: Request): void {
  const cookieAttrs = isHttpsSessionContext(req)
    ? '; Secure; SameSite=None; Partitioned'
    : '; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${7 * 24 * 3600}; HttpOnly${cookieAttrs}`
  );
}

export function clearSessionCookie(res: Response, req?: Request): void {
  const cookieAttrs = isHttpsSessionContext(req)
    ? '; Secure; SameSite=None; Partitioned'
    : '; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly${cookieAttrs}`
  );
}

const REG_BRIDGE_COOKIE_NAME = 'gb_reg_sync';
const REG_BRIDGE_TTL_MS = 24 * 60 * 60 * 1000;

interface RegistrationBridgePayload {
  user: UserRecord;
  store?: StoreRecord;
  exp: number;
}

function getBridgeAesKey(): Buffer {
  return crypto.createHash('sha256').update(`bridge:${getJwtSecret()}`).digest();
}

export function encodeRegistrationBridge(payload: { user: UserRecord; store?: StoreRecord }): string {
  const data: RegistrationBridgePayload = {
    user: payload.user,
    ...(payload.store ? { store: payload.store } : {}),
    exp: Date.now() + REG_BRIDGE_TTL_MS,
  };
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getBridgeAesKey(), iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decodeRegistrationBridge(raw: string | undefined): { user: UserRecord; store?: StoreRecord } | null {
  if (!raw) return null;
  const parts = raw.split('.');
  if (parts.length !== 3) return null;
  try {
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ciphertext = Buffer.from(parts[2], 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', getBridgeAesKey(), iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(decrypted) as RegistrationBridgePayload;
    if (!parsed?.user?.email || !parsed?.user?.passwordHash || typeof parsed.exp !== 'number') {
      return null;
    }
    if (parsed.exp <= Date.now()) return null;
    return { user: parsed.user, store: parsed.store };
  } catch {
    return null;
  }
}

export function setRegistrationBridgeCookie(
  res: Response,
  payload: { user: UserRecord; store?: StoreRecord },
  req?: Request
): void {
  const cookieAttrs = isHttpsSessionContext(req)
    ? '; Secure; SameSite=None; Partitioned'
    : '; SameSite=Lax';
  const token = encodeRegistrationBridge(payload);
  res.append(
    'Set-Cookie',
    `${REG_BRIDGE_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${24 * 3600}; HttpOnly${cookieAttrs}`
  );
}

export function readRegistrationBridgeCookie(req: Request): { user: UserRecord; store?: StoreRecord } | null {
  const cookies = parseCookies(req.headers.cookie);
  return decodeRegistrationBridge(cookies[REG_BRIDGE_COOKIE_NAME]);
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
      let found = db.users.find((u) => u._id === payload.sub);
      if (!found) {
        found = (await findUserByIdFromMongo(payload.sub)) ?? undefined;
      }
      if (!found && payload.email) {
        found = (await findUserByEmailFromMongo(payload.email)) ?? undefined;
      }
      if (!found && getStorageEngine() !== 'mongodb' && payload.email) {
        const nowIso = new Date().toISOString();
        const recoveredUser: PublicUser = {
          _id: payload.sub,
          name: payload.name || payload.email.split('@')[0] || 'GreenBasket User',
          email: payload.email.trim().toLowerCase(),
          photoUrl: '',
          role: payload.role,
          ...(payload.storeId ? { storeId: payload.storeId } : {}),
          ...(payload.storeName ? { storeName: payload.storeName } : {}),
          isActive: true,
          createdAt: nowIso,
          lastLoginAt: nowIso,
        };
        req.user = recoveredUser;
        req._authResolved = true;
        req._authViaCookie = viaCookie;
        req._authHasAuth = true;
        return { user: recoveredUser, viaCookie, hasAuth: true };
      }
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
          authProvider: 'google',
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
