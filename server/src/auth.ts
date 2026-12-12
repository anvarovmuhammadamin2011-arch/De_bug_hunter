import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { getOrCreateCiUser, getUserById, type UserRow } from "./db.js";

/**
 * Passwords: scrypt (node:crypto, no native deps).
 * Tokens: compact HS256 JWT-style bearer tokens signed with AUTH_SECRET.
 * Set AUTH_SECRET in production; the fallback is a dev-only constant.
 */
// index.ts also loads .env, but imports evaluate first — load here so
// AUTH_SECRET from .env is honoured when this module initializes.
try { process.loadEnvFile(); } catch { /* .env optional */ }
const AUTH_SECRET = process.env.AUTH_SECRET || "dev-only-change-me-in-production";
if (!process.env.AUTH_SECRET) {
  console.warn("[auth] AUTH_SECRET is not set — using dev fallback secret. Set AUTH_SECRET in production!");
}
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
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

export function getBearerUserId(req: Request): string | null {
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
    return getOrCreateCiUser().id;
  }
  return null;
}

/** Returns the DB user for a valid bearer token, else null. */
export function getBearerUser(req: Request): UserRow | null {
  const id = getBearerUserId(req);
  return id ? getUserById(id) : null;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const user = getBearerUser(req);
  if (!user) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  req.userId = user.id;
  req.userEmail = user.email;
  next();
}
