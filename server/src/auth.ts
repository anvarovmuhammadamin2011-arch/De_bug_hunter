import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { getOrCreateCiUser, getUserByCiTokenHash, getUserById, hashKey, type UserRow } from "./db.js";

/**
 * Passwords: scrypt (node:crypto, no native deps).
 * Tokens: compact HS256 JWT-style bearer tokens signed with AUTH_SECRET.
 * Set AUTH_SECRET in production; the fallback is a dev-only constant.
 */
// index.ts also loads .env, but imports evaluate first — load here so
// AUTH_SECRET from .env is honoured when this module initializes.
try { process.loadEnvFile(); } catch { /* .env optional */ }
const configuredAuthSecret = process.env.AUTH_SECRET;
if (!configuredAuthSecret && process.env.NODE_ENV === "production") {
  // Fail closed: a production deployment must never sign tokens / encrypt
  // OAuth tokens with a publicly known fallback secret.
  throw new Error("[auth] AUTH_SECRET is required in production — refusing to start with the dev fallback secret.");
}
const AUTH_SECRET = configuredAuthSecret || "dev-only-change-me-in-production";
if (!configuredAuthSecret) {
  console.warn("[auth] AUTH_SECRET is not set — using dev-only fallback secret. Set AUTH_SECRET in production!");
}
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

/** AES-256-GCM secret encryption keyed by AUTH_SECRET (for stored OAuth tokens). */
const ENCRYPTION_KEY = createHash("sha256").update(AUTH_SECRET).digest();

export function encryptSecret(plain: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", ENCRYPTION_KEY, iv);
  const enc = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `gcm:${iv.toString("base64")}:${tag.toString("base64")}:${enc.toString("base64")}`;
}

export function decryptSecret(stored: string | null): string | null {
  if (!stored?.startsWith("gcm:")) return null;
  try {
    const [, ivB64, tagB64, dataB64] = stored.split(":");
    const decipher = createDecipheriv("aes-256-gcm", ENCRYPTION_KEY, Buffer.from(ivB64, "base64"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(dataB64, "base64")), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

export function verifyPassword(password: string, stored: string): boolean {
  const [scheme, salt, hash] = stored.split(":");
  if (scheme !== "scrypt" || !salt || !hash) return false;
  const candidate = scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, "hex");
  return candidate.length === expected.length && timingSafeEqual(candidate, expected);
}

function b64url(input: string): string {
  return Buffer.from(input).toString("base64url");
}

export function signToken(user: UserRow): string {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ sub: user.id, email: user.email, exp: Math.floor((Date.now() + TOKEN_TTL_MS) / 1000) }));
  const sig = createHmac("sha256", AUTH_SECRET).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

export function verifyToken(token: string): { sub: string; email: string } | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = createHmac("sha256", AUTH_SECRET).update(`${header}.${payload}`).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const body = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { sub: string; email: string; exp: number };
    if (!body.sub || typeof body.exp !== "number" || body.exp * 1000 < Date.now()) return null;
    return { sub: body.sub, email: body.email };
  } catch {
    return null;
  }
}

export interface AuthenticatedRequest extends Request {
  userId?: string;
  userEmail?: string;
}

export async function getBearerUserId(req: Request): Promise<string | null> {
  const header = req.header("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (token) {
    const verified = verifyToken(token);
    if (verified?.sub) return verified.sub;
  }
  // CI machine token: GitHub Actions and other pipelines present
  // `x-debughunter-token: <DEBUGHUNTER_CI_TOKEN>` mapped to a service user.
  const ciToken = process.env.DEBUGHUNTER_CI_TOKEN || "";
  if (ciToken && req.header("x-debughunter-token") === ciToken) {
    return (await getOrCreateCiUser()).id;
  }
  // Personal CI token: `Authorization: Bearer dhci_…` generated in dashboard settings.
  if (token.startsWith("dhci_")) {
    const user = await getUserByCiTokenHash(hashKey(token));
    if (user) return user.id;
  }
  return null;
}

/** Returns the DB user for a valid bearer token, else null. */
export async function getBearerUser(req: Request): Promise<UserRow | null> {
  const id = await getBearerUserId(req);
  return id ? getUserById(id) : null;
}

/* ------------------------------ OAuth ------------------------------ */
export type OAuthProvider = "github" | "google";

export function oauthConfigured(provider: OAuthProvider): boolean {
  return provider === "github"
    ? Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET)
    : Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
}

export function oauthStartUrl(provider: OAuthProvider, redirectUri: string, state: string): string {
  if (provider === "github") {
    const q = new URLSearchParams({ client_id: process.env.GITHUB_CLIENT_ID ?? "", redirect_uri: redirectUri, state, scope: "repo read:user user:email" });
    return `https://github.com/login/oauth/authorize?${q.toString()}`;
  }
  const q = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID ?? "", redirect_uri: redirectUri, state,
    response_type: "code", scope: "openid email profile", access_type: "online", prompt: "select_account",
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${q.toString()}`;
}

export interface OAuthIdentity { email: string; name: string | null; providerUserId: string; accessToken?: string }

export async function exchangeOAuthCode(provider: OAuthProvider, code: string, redirectUri: string): Promise<OAuthIdentity> {
  if (provider === "github") {
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify({ client_id: process.env.GITHUB_CLIENT_ID, client_secret: process.env.GITHUB_CLIENT_SECRET, code, redirect_uri: redirectUri }),
    });
    const tokenJson = (await tokenRes.json().catch(() => ({}))) as { access_token?: string; error?: string };
    if (!tokenJson.access_token) throw new Error(`GitHub token exchange failed: ${tokenJson.error ?? tokenRes.status}`);
    const gh = (path: string) => fetch(`https://api.github.com${path}`, { headers: { authorization: `Bearer ${tokenJson.access_token}`, accept: "application/vnd.github+json", "user-agent": "DebugHunter" } });
    const me = (await (await gh("/user")).json().catch(() => ({}))) as { id?: number; name?: string | null; email?: string | null };
    let email = me.email ?? null;
    if (!email) {
      const emails = (await (await gh("/user/emails")).json().catch(() => [])) as { email: string; primary: boolean; verified: boolean }[];
      email = emails.find((e) => e.primary && e.verified)?.email ?? emails.find((e) => e.verified)?.email ?? emails[0]?.email ?? null;
    }
    if (!me.id || !email) throw new Error("GitHub profile did not return an email");
    return { email, name: me.name ?? null, providerUserId: String(me.id), accessToken: tokenJson.access_token };
  }
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code, client_id: process.env.GOOGLE_CLIENT_ID ?? "", client_secret: process.env.GOOGLE_CLIENT_SECRET ?? "", redirect_uri: redirectUri, grant_type: "authorization_code" }),
  });
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as { access_token?: string; error?: string };
  if (!tokenJson.access_token) throw new Error(`Google token exchange failed: ${tokenJson.error ?? tokenRes.status}`);
  const info = (await (await fetch("https://openidconnect.googleapis.com/v1/userinfo", { headers: { authorization: `Bearer ${tokenJson.access_token}` } })).json().catch(() => ({}))) as { sub?: string; email?: string; name?: string };
  if (!info.sub || !info.email) throw new Error("Google profile did not return an email");
  return { email: info.email, name: info.name ?? null, providerUserId: info.sub };
}

export async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  const user = await getBearerUser(req);
  if (!user) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  req.userId = user.id;
  req.userEmail = user.email;
  next();
}
