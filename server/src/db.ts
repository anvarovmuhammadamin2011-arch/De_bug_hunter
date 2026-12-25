import Database from "better-sqlite3";
import { createClient, type Client } from "@libsql/client";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import type { AuditKeyRow, KeyStatus, ScanReportData } from "./types.js";

/**
 * Dual-mode database layer:
 * - TURSO_DATABASE_URL (+ TURSO_AUTH_TOKEN) set → remote Turso/libSQL (persistent cloud SQLite)
 * - otherwise → local better-sqlite3 file (DH_DB_PATH or ./data/debughunter.db)
 * The exact same schema and SHA-256 key-hashing logic runs on both.
 * All functions are async because the libSQL client is async; the local
 * driver simply wraps better-sqlite3's sync API.
 */

type Row = Record<string, unknown>;

interface Driver {
  exec(sql: string): Promise<void>;
  get(sql: string, params?: unknown[]): Promise<Row | undefined>;
  all(sql: string, params?: unknown[]): Promise<Row[]>;
  run(sql: string, params?: unknown[]): Promise<{ changes: number }>;
}

function normalizeRow(row: Row): Row {
  const out: Row = {};
  for (const [k, v] of Object.entries(row)) out[k] = typeof v === "bigint" ? Number(v) : v;
  return out;
}

class LocalDriver implements Driver {
  constructor(private db: InstanceType<typeof Database>) {}
  async exec(sql: string): Promise<void> { this.db.exec(sql); }
  async get(sql: string, params: unknown[] = []): Promise<Row | undefined> {
    return this.db.prepare(sql).get(...params) as Row | undefined;
  }
  async all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return this.db.prepare(sql).all(...params) as Row[];
  }
  async run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return { changes: this.db.prepare(sql).run(...params).changes };
  }
  columns(table: string): string[] {
    return (this.db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).map((c) => c.name);
  }
}

class LibsqlDriver implements Driver {
  constructor(private client: Client) {}
  async exec(sql: string): Promise<void> { await this.client.executeMultiple(sql); }
  async get(sql: string, params: unknown[] = []): Promise<Row | undefined> {
    const r = await this.client.execute({ sql, args: params as never[] });
    return r.rows[0] ? normalizeRow(r.rows[0] as Row) : undefined;
  }
  async all(sql: string, params: unknown[] = []): Promise<Row[]> {
    const r = await this.client.execute({ sql, args: params as never[] });
    return r.rows.map((row) => normalizeRow(row as Row));
  }
  async run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    const r = await this.client.execute({ sql, args: params as never[] });
    return { changes: Number(r.rowsAffected ?? 0) };
  }
  async columns(table: string): Promise<string[]> {
    const rows = await this.all(`PRAGMA table_info(${table})`);
    return rows.map((r) => String(r.name));
  }
}

let driver: Driver;
let localDriver: LocalDriver | null = null;

async function tableColumns(table: string): Promise<string[]> {
  return localDriver ? localDriver.columns(table) : (driver as LibsqlDriver).columns(table);
}

async function initSchema(): Promise<void> {
  await driver.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT,
  password_hash TEXT NOT NULL,
  tos_accepted INTEGER NOT NULL DEFAULT 0,
  oauth_provider TEXT,
  oauth_id TEXT,
  github_access_token_enc TEXT,
  ci_token_hash TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payment_events (
  id TEXT PRIMARY KEY,
  provider_event_id TEXT UNIQUE NOT NULL,
  payload TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_keys (
  id TEXT PRIMARY KEY,
  key TEXT UNIQUE NOT NULL,
  key_hint TEXT,
  user_id TEXT REFERENCES users(id),
  verify_of TEXT,
  project_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'READY',
  created_at TEXT NOT NULL,
  used_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_reports (
  id TEXT PRIMARY KEY,
  audit_key_id TEXT NOT NULL REFERENCES audit_keys(id),
  target_url TEXT NOT NULL,
  security_score INTEGER NOT NULL,
  discovered_endpoints TEXT NOT NULL,
  vulnerabilities TEXT NOT NULL,
  passed_checks TEXT NOT NULL DEFAULT '[]',
  checks_run INTEGER NOT NULL DEFAULT 0,
  ai_provider TEXT NOT NULL DEFAULT 'local',
  created_at TEXT NOT NULL,
  executive_summary TEXT,
  attack_chain TEXT,
  remediation_order TEXT
);
CREATE TABLE IF NOT EXISTS verified_domains (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  host TEXT NOT NULL,
  token TEXT NOT NULL,
  verified_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(user_id, host)
);
CREATE TABLE IF NOT EXISTS url_scans (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  domain_id TEXT,
  target_url TEXT NOT NULL,
  status TEXT NOT NULL,
  progress TEXT NOT NULL DEFAULT '{}',
  findings TEXT NOT NULL DEFAULT '[]',
  notes TEXT NOT NULL DEFAULT '[]',
  error TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT
);
`);
  // Migrations for older local databases (add missing columns, ignore duplicates).
  const addIfMissing = async (table: string, col: string, type: string) => {
    const cols = await tableColumns(table);
    if (!cols.includes(col)) await driver.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${type}`);
  };
  await addIfMissing("audit_keys", "key_hint", "TEXT");
  await addIfMissing("audit_keys", "user_id", "TEXT");
  await addIfMissing("audit_keys", "verify_of", "TEXT");
  await addIfMissing("users", "oauth_provider", "TEXT");
  await addIfMissing("users", "oauth_id", "TEXT");
  await addIfMissing("users", "github_access_token_enc", "TEXT");
  await addIfMissing("users", "ci_token_hash", "TEXT");
  await addIfMissing("audit_reports", "executive_summary", "TEXT");
  await addIfMissing("audit_reports", "attack_chain", "TEXT");
  await addIfMissing("audit_reports", "remediation_order", "TEXT");

  // Hash any legacy plaintext keys in place (hint kept for masked display).
  const rows = await driver.all("SELECT id, key FROM audit_keys");
  let migrated = 0;
  for (const r of rows) {
    const key = String(r.key);
    if (!/^[0-9a-f]{64}$/.test(key)) {
      await driver.run("UPDATE audit_keys SET key = ?, key_hint = ? WHERE id = ?", [hashKey(key), key.slice(0, 14), r.id]);
      migrated++;
    }
  }
  if (migrated > 0) console.log(`[db] hashed ${migrated} legacy plaintext key(s) (SHA-256)`);

  // A scan interrupted by a restart can never finish; return its key to READY.
  const reset = await driver.run("UPDATE audit_keys SET status = 'READY' WHERE status = 'SCANNING'");
  if (reset.changes > 0) console.log(`[db] reset ${reset.changes} interrupted SCANNING key(s) to READY`);
}

export async function initDb(): Promise<void> {
  const tursoUrl = process.env.TURSO_DATABASE_URL?.trim();
  if (tursoUrl) {
    const client = createClient({ url: tursoUrl, authToken: process.env.TURSO_AUTH_TOKEN?.trim() || undefined });
    driver = new LibsqlDriver(client);
    console.log("[db] using Turso/libSQL remote database");
  } else {
    const dbPath = process.env.DH_DB_PATH || join(process.cwd(), "data", "debughunter.db");
    mkdirSync(dirname(dbPath), { recursive: true });
    const sqlite = new Database(dbPath);
    sqlite.pragma("journal_mode = WAL");
    sqlite.pragma("foreign_keys = ON");
    localDriver = new LocalDriver(sqlite);
    driver = localDriver;
    console.log(`[db] using local SQLite at ${dbPath}`);
  }
  await initSchema();
}

/* ------------------------------- helpers ------------------------------- */

export function hashKey(secret: string): string {
  return createHash("sha256").update(secret).digest("hex");
}

export function maskKey(secret: string): string {
  return secret.length > 14 ? `${secret.slice(0, 14)}••••••` : secret;
}

/** Masked display from a stored row (hint only — the secret is hashed away). */
export function maskHint(hint: string | null): string {
  return hint ? `${hint}••••••` : "dh_once_••••••";
}

function rowToKey(r: Row): AuditKeyRow {
  return {
    id: r.id as string,
    key: r.key as string,
    keyHint: (r.key_hint as string | null) ?? null,
    userId: (r.user_id as string | null) ?? null,
    verifyOf: (r.verify_of as string | null) ?? null,
    projectName: r.project_name as string,
    status: r.status as KeyStatus,
    createdAt: r.created_at as string,
    usedAt: (r.used_at as string | null) ?? null,
  };
}

export async function generateAuditKey(projectName: string, userId: string | null = null, verifyOf: string | null = null): Promise<{ auditKey: AuditKeyRow; secret: string }> {
  const secret = `dh_once_${randomBytes(12).toString("hex")}`; // 24 hex chars — returned ONCE, never stored
  const row: AuditKeyRow = {
    id: randomUUID(),
    key: hashKey(secret),
    keyHint: secret.slice(0, 14),
    userId,
    verifyOf,
    projectName: projectName.trim() || "unnamed-project",
    status: "READY",
    createdAt: new Date().toISOString(),
    usedAt: null,
  };
  await driver.run(
    "INSERT INTO audit_keys (id, key, key_hint, user_id, verify_of, project_name, status, created_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [row.id, row.key, row.keyHint, row.userId, row.verifyOf, row.projectName, row.status, row.createdAt, null],
  );
  return { auditKey: row, secret };
}

export async function getKeyById(id: string): Promise<AuditKeyRow | null> {
  const r = await driver.get("SELECT * FROM audit_keys WHERE id = ?", [id]);
  return r ? rowToKey(r) : null;
}

export async function getKeyBySecret(secret: string): Promise<AuditKeyRow | null> {
  const r = await driver.get("SELECT * FROM audit_keys WHERE key = ?", [hashKey(secret)]);
  return r ? rowToKey(r) : null;
}

export async function getKeyByVerifyOf(originalKeyId: string): Promise<AuditKeyRow | null> {
  const r = await driver.get("SELECT * FROM audit_keys WHERE verify_of = ?", [originalKeyId]);
  return r ? rowToKey(r) : null;
}

/** Unconditional delete — only for cleaning up a failed verify attempt. */
export async function deleteKeyInternal(keyId: string): Promise<void> {
  await driver.run("DELETE FROM audit_reports WHERE audit_key_id = ?", [keyId]);
  await driver.run("DELETE FROM audit_keys WHERE id = ?", [keyId]);
}

export interface KeyListItem extends Omit<AuditKeyRow, "key" | "keyHint"> {
  keyMasked: string;
  reportId: string | null;
  securityScore: number | null;
  vulnerabilityCount: number | null;
  targetUrl: string | null;
}

function keyRowToListItem(r: Row): KeyListItem {
  const k = rowToKey(r);
  let vulnCount: number | null = null;
  try {
    // Intentional demo/fixture findings are stored for transparency but are
    // not real risk, so list counts exclude them (matches report score).
    const list = r.vulns ? (JSON.parse(r.vulns as string) as Array<{ confidence?: string }>) : null;
    vulnCount = list ? list.filter((v) => v?.confidence !== "demo").length : null;
  } catch { vulnCount = null; }
  return {
    id: k.id, userId: k.userId, verifyOf: k.verifyOf, projectName: k.projectName, status: k.status, createdAt: k.createdAt, usedAt: k.usedAt,
    keyMasked: maskHint(k.keyHint),
    reportId: (r.report_id as string | null) ?? null,
    securityScore: r.score === null || r.score === undefined ? null : Number(r.score),
    vulnerabilityCount: vulnCount,
    targetUrl: (r.target_url as string | null) ?? null,
  };
}

const KEY_LIST_SELECT = `
    SELECT k.*, r.id AS report_id, r.security_score AS score, r.target_url AS target_url, r.vulnerabilities AS vulns
    FROM audit_keys k LEFT JOIN audit_reports r ON r.audit_key_id = k.id`;

export async function listKeys(): Promise<KeyListItem[]> {
  const rows = await driver.all(`${KEY_LIST_SELECT} ORDER BY k.created_at DESC`);
  return rows.map(keyRowToListItem);
}

/** Owner-scoped list: own keys + legacy pre-auth keys (user_id NULL). */
export async function listKeysForUser(userId: string | null): Promise<KeyListItem[]> {
  if (!userId) return listKeys();
  const rows = await driver.all(
    `${KEY_LIST_SELECT} WHERE k.user_id = ? OR k.user_id IS NULL ORDER BY k.created_at DESC`,
    [userId],
  );
  return rows.map(keyRowToListItem);
}

/** Delete a key and its reports. Only the owner may delete. */
export async function deleteKeyForUser(keyId: string, userId: string): Promise<boolean> {
  const key = await getKeyById(keyId);
  if (!key || key.userId !== userId) return false;
  await driver.run("DELETE FROM audit_reports WHERE audit_key_id = ?", [keyId]);
  await driver.run("DELETE FROM audit_keys WHERE id = ?", [keyId]);
  return true;
}

export async function setKeyStatus(id: string, status: KeyStatus, usedAt: string | null = null): Promise<void> {
  await driver.run("UPDATE audit_keys SET status = ?, used_at = COALESCE(?, used_at) WHERE id = ?", [status, usedAt, id]);
}

export async function saveReport(report: ScanReportData): Promise<void> {
  await driver.run(
    `INSERT INTO audit_reports (id, audit_key_id, target_url, security_score, discovered_endpoints, vulnerabilities, passed_checks, checks_run, ai_provider, created_at, executive_summary, attack_chain, remediation_order)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      report.id, report.auditKeyId, report.targetUrl, report.securityScore,
      JSON.stringify(report.discoveredEndpoints), JSON.stringify(report.vulnerabilities),
      JSON.stringify(report.passedChecks), report.checksRun, report.aiProvider, report.createdAt,
      report.executiveSummary ?? null,
      report.attackChain ? JSON.stringify(report.attackChain) : null,
      report.remediationOrder ? JSON.stringify(report.remediationOrder) : null,
    ],
  );
}

export async function getReportByKeyId(keyId: string): Promise<ScanReportData | null> {
  const r = await driver.get("SELECT * FROM audit_reports WHERE audit_key_id = ? ORDER BY created_at DESC LIMIT 1", [keyId]);
  if (!r) return null;
  return {
    id: r.id as string,
    auditKeyId: r.audit_key_id as string,
    targetUrl: r.target_url as string,
    securityScore: Number(r.security_score),
    discoveredEndpoints: JSON.parse(r.discovered_endpoints as string),
    vulnerabilities: JSON.parse(r.vulnerabilities as string),
    executiveSummary: (r.executive_summary as string | null) ?? undefined,
    attackChain: r.attack_chain ? (JSON.parse(r.attack_chain as string) as string[]) : undefined,
    remediationOrder: r.remediation_order ? (JSON.parse(r.remediation_order as string) as string[]) : undefined,
    passedChecks: JSON.parse((r.passed_checks as string) || "[]"),
    checksRun: Number(r.checks_run ?? 0),
    aiProvider: r.ai_provider as string,
    createdAt: r.created_at as string,
  };
}

/* ------------------------------- users ------------------------------- */
export interface UserRow {
  id: string; email: string; name: string | null; passwordHash: string; tosAccepted: boolean; createdAt: string;
  oauthProvider: string | null; oauthId: string | null; githubAccessTokenEnc: string | null; ciTokenHash: string | null;
}

function rowToUser(r: Row): UserRow {
  return {
    id: r.id as string, email: r.email as string, name: (r.name as string | null) ?? null,
    passwordHash: r.password_hash as string, tosAccepted: Boolean(r.tos_accepted), createdAt: r.created_at as string,
    oauthProvider: (r.oauth_provider as string | null) ?? null,
    oauthId: (r.oauth_id as string | null) ?? null,
    githubAccessTokenEnc: (r.github_access_token_enc as string | null) ?? null,
    ciTokenHash: (r.ci_token_hash as string | null) ?? null,
  };
}

export async function createUser(email: string, name: string | null, passwordHash: string, tosAccepted: boolean): Promise<UserRow> {
  const id = randomUUID();
  const createdAt = new Date().toISOString();
  await driver.run(
    "INSERT INTO users (id, email, name, password_hash, tos_accepted, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    [id, email.toLowerCase(), name, passwordHash, tosAccepted ? 1 : 0, createdAt],
  );
  return { id, email: email.toLowerCase(), name, passwordHash, tosAccepted, createdAt, oauthProvider: null, oauthId: null, githubAccessTokenEnc: null, ciTokenHash: null };
}

export async function updateUserOAuth(id: string, provider: string, oauthId: string, githubAccessTokenEnc: string | null): Promise<void> {
  await driver.run(
    "UPDATE users SET oauth_provider = ?, oauth_id = ?, github_access_token_enc = COALESCE(?, github_access_token_enc) WHERE id = ?",
    [provider, oauthId, githubAccessTokenEnc, id],
  );
}

export async function setUserCiTokenHash(id: string, hash: string | null): Promise<void> {
  await driver.run("UPDATE users SET ci_token_hash = ? WHERE id = ?", [hash, id]);
}

export async function getUserByCiTokenHash(hash: string): Promise<UserRow | null> {
  const r = await driver.get("SELECT * FROM users WHERE ci_token_hash = ?", [hash]);
  return r ? rowToUser(r) : null;
}

/** Strictly one free trial key per account (ab-use guard). */
export async function mintTrialKeyIfNone(userId: string): Promise<{ auditKey: AuditKeyRow; secret: string } | null> {
  const existing = await driver.get(
    "SELECT id FROM audit_keys WHERE user_id = ? AND project_name LIKE 'Free Trial%' LIMIT 1", [userId],
  );
  if (existing) return null;
  return generateAuditKey("Free Trial Audit", userId);
}

export async function getUserByEmail(email: string): Promise<UserRow | null> {
  const r = await driver.get("SELECT * FROM users WHERE email = ?", [email.toLowerCase()]);
  return r ? rowToUser(r) : null;
}

export async function getUserById(id: string): Promise<UserRow | null> {
  const r = await driver.get("SELECT * FROM users WHERE id = ?", [id]);
  return r ? rowToUser(r) : null;
}

/** Service user used by the CI token (x-debughunter-token). Created on first use. */
export async function getOrCreateCiUser(): Promise<UserRow> {
  const existing = await getUserByEmail("ci@debughunter.local");
  if (existing) return existing;
  return await createUser("ci@debughunter.local", "DebugHunter CI", "scrypt:disabled:disabled", true);
}

/** Idempotency for payment webhooks: returns false if this event was already processed. */
export async function claimPaymentEvent(providerEventId: string, payload: unknown): Promise<boolean> {
  try {
    await driver.run(
      "INSERT INTO payment_events (id, provider_event_id, payload, created_at) VALUES (?, ?, ?, ?)",
      [randomUUID(), providerEventId, JSON.stringify(payload), new Date().toISOString()],
    );
    return true;
  } catch {
    return false; // unique constraint → duplicate delivery
  }
}

export function newId(): string { return randomUUID(); }

/* ----------------------- domain ownership & URL scans ----------------------- */

export interface DomainRow { id: string; userId: string; host: string; token: string; verifiedAt: string | null; createdAt: string }

function rowToDomain(r: Row): DomainRow {
  return {
    id: r.id as string, userId: r.user_id as string, host: r.host as string, token: r.token as string,
    verifiedAt: (r.verified_at as string | null) ?? null, createdAt: r.created_at as string,
  };
}

export async function createDomain(userId: string, host: string, token: string): Promise<DomainRow> {
  const row: DomainRow = { id: newId(), userId, host, token, verifiedAt: null, createdAt: new Date().toISOString() };
  await driver.run(
    "INSERT INTO verified_domains (id, user_id, host, token, verified_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
    [row.id, userId, host, token, row.createdAt],
  );
  return row;
}

export async function getDomainByUserHost(userId: string, host: string): Promise<DomainRow | null> {
  const r = await driver.get("SELECT * FROM verified_domains WHERE user_id = ? AND host = ?", [userId, host]);
  return r ? rowToDomain(r) : null;
}

export async function getDomainForUser(id: string, userId: string): Promise<DomainRow | null> {
  const r = await driver.get("SELECT * FROM verified_domains WHERE id = ? AND user_id = ?", [id, userId]);
  return r ? rowToDomain(r) : null;
}

export async function listDomainsForUser(userId: string): Promise<DomainRow[]> {
  return (await driver.all("SELECT * FROM verified_domains WHERE user_id = ? ORDER BY created_at DESC", [userId])).map(rowToDomain);
}

export async function markDomainVerified(id: string): Promise<void> {
  await driver.run("UPDATE verified_domains SET verified_at = ? WHERE id = ?", [new Date().toISOString(), id]);
}

export async function hasVerifiedDomain(userId: string, host: string): Promise<DomainRow | null> {
  const r = await driver.get(
    "SELECT * FROM verified_domains WHERE user_id = ? AND host = ? AND verified_at IS NOT NULL", [userId, host],
  );
  return r ? rowToDomain(r) : null;
}

export interface UrlScanRow {
  id: string; userId: string; domainId: string | null; targetUrl: string; status: string;
  progress: Record<string, unknown>; findings: unknown[]; notes: string[]; error: string | null;
  createdAt: string; finishedAt: string | null;
}

function rowToScan(r: Row): UrlScanRow {
  return {
    id: r.id as string, userId: r.user_id as string, domainId: (r.domain_id as string | null) ?? null,
    targetUrl: r.target_url as string, status: r.status as string,
    progress: JSON.parse((r.progress as string) || "{}"), findings: JSON.parse((r.findings as string) || "[]"),
    notes: JSON.parse((r.notes as string) || "[]"), error: (r.error as string | null) ?? null,
    createdAt: r.created_at as string, finishedAt: (r.finished_at as string | null) ?? null,
  };
}

export async function insertUrlScan(args: { id: string; userId: string; domainId: string | null; targetUrl: string; createdAt: string }): Promise<void> {
  await driver.run(
    "INSERT INTO url_scans (id, user_id, domain_id, target_url, status, created_at) VALUES (?, ?, ?, ?, 'QUEUED', ?)",
    [args.id, args.userId, args.domainId, args.targetUrl, args.createdAt],
  );
}

export async function saveUrlScanResult(
  id: string,
  status: "DONE" | "FAILED",
  result: { progress: Record<string, unknown>; findings: unknown[]; notes: string[]; error: string | null; finishedAt: string },
): Promise<void> {
  await driver.run(
    "UPDATE url_scans SET status = ?, progress = ?, findings = ?, notes = ?, error = ?, finished_at = ? WHERE id = ?",
    [status, JSON.stringify(result.progress), JSON.stringify(result.findings), JSON.stringify(result.notes), result.error, result.finishedAt, id],
  );
}

export async function getUrlScan(id: string): Promise<UrlScanRow | null> {
  const r = await driver.get("SELECT * FROM url_scans WHERE id = ?", [id]);
  return r ? rowToScan(r) : null;
}

export async function listUrlScansForUser(userId: string, limit = 50): Promise<UrlScanRow[]> {
  return (await driver.all("SELECT * FROM url_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ?", [userId, limit])).map(rowToScan);
}

export async function countActiveUrlScans(userId: string): Promise<number> {
  const r = await driver.get("SELECT COUNT(*) AS n FROM url_scans WHERE user_id = ? AND status IN ('QUEUED', 'RUNNING')", [userId]);
  return Number(r?.n ?? 0);
}

/** A scan cannot survive a restart: anything still queued or running is marked failed. */
export async function failInterruptedUrlScans(): Promise<number> {
  const res = await driver.run(
    "UPDATE url_scans SET status = 'FAILED', error = 'server restarted before the scan finished', finished_at = ? WHERE status IN ('QUEUED', 'RUNNING')",
    [new Date().toISOString()],
  );
  return res.changes;
}
