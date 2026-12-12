import Database from "better-sqlite3";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import type { AuditKeyRow, KeyStatus, ScanReportData } from "./types.js";

const DB_PATH = process.env.DH_DB_PATH || join(process.cwd(), "data", "debughunter.db");
mkdirSync(dirname(DB_PATH), { recursive: true });

export const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS audit_keys (
  id TEXT PRIMARY KEY,
  key TEXT UNIQUE NOT NULL,
  key_hint TEXT,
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
  created_at TEXT NOT NULL
);
`);

// --- Migration: hash stored keys -------------------------------------------
// Older databases stored plaintext keys. Hash them in place (keeping a
// 14-char hint for masked display) so the secret itself never rests in the DB.
const reportColumns = db.prepare("PRAGMA table_info(audit_reports)").all() as { name: string }[];
for (const [col, type] of [["executive_summary", "TEXT"], ["attack_chain", "TEXT"], ["remediation_order", "TEXT"]] as const) {
  if (!reportColumns.some((c) => c.name === col)) db.exec(`ALTER TABLE audit_reports ADD COLUMN ${col} ${type}`);
}

const columns = db.prepare("PRAGMA table_info(audit_keys)").all() as { name: string }[];
if (!columns.some((c) => c.name === "key_hint")) {
  db.exec("ALTER TABLE audit_keys ADD COLUMN key_hint TEXT");
}
export function hashKey(secret: string): string {
  return createHash("sha256").update(secret).digest("hex");
}
{
  const rows = db.prepare("SELECT id, key FROM audit_keys").all() as { id: string; key: string }[];
  const upd = db.prepare("UPDATE audit_keys SET key = ?, key_hint = ? WHERE id = ?");
  let migrated = 0;
  for (const r of rows) {
    if (!/^[0-9a-f]{64}$/.test(r.key)) {
      upd.run(hashKey(r.key), r.key.slice(0, 14), r.id);
      migrated++;
    }
  }
  if (migrated > 0) console.log(`[db] hashed ${migrated} legacy plaintext key(s) (SHA-256)`);
}

// A scan interrupted by a restart can never finish; return its key to READY.
const reset = db.prepare("UPDATE audit_keys SET status = 'READY' WHERE status = 'SCANNING'").run();
if (reset.changes > 0) console.log(`[db] reset ${reset.changes} interrupted SCANNING key(s) to READY`);

export function maskKey(secret: string): string {
  return secret.length > 14 ? `${secret.slice(0, 14)}••••••` : secret;
}

/** Masked display from a stored row (hint only — the secret is hashed away). */
export function maskHint(hint: string | null): string {
  return hint ? `${hint}••••••` : "dh_once_••••••";
}

function rowToKey(r: Record<string, unknown>): AuditKeyRow {
  return {
    id: r.id as string,
    key: r.key as string,
    keyHint: (r.key_hint as string | null) ?? null,
    projectName: r.project_name as string,
    status: r.status as KeyStatus,
    createdAt: r.created_at as string,
    usedAt: (r.used_at as string | null) ?? null,
  };
}

export function generateAuditKey(projectName: string): { auditKey: AuditKeyRow; secret: string } {
  const secret = `dh_once_${randomBytes(12).toString("hex")}`; // 24 hex chars — returned ONCE, never stored
  const row: AuditKeyRow = {
    id: randomUUID(),
    key: hashKey(secret),
    keyHint: secret.slice(0, 14),
    projectName: projectName.trim() || "unnamed-project",
    status: "READY",
    createdAt: new Date().toISOString(),
    usedAt: null,
  };
  db.prepare("INSERT INTO audit_keys (id, key, key_hint, project_name, status, created_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(row.id, row.key, row.keyHint, row.projectName, row.status, row.createdAt, null);
  return { auditKey: row, secret };
}

export function getKeyById(id: string): AuditKeyRow | null {
  const r = db.prepare("SELECT * FROM audit_keys WHERE id = ?").get(id) as Record<string, unknown> | undefined;
  return r ? rowToKey(r) : null;
}

export function getKeyBySecret(secret: string): AuditKeyRow | null {
  const r = db.prepare("SELECT * FROM audit_keys WHERE key = ?").get(hashKey(secret)) as Record<string, unknown> | undefined;
  return r ? rowToKey(r) : null;
}

export interface KeyListItem extends Omit<AuditKeyRow, "key" | "keyHint"> {
  keyMasked: string;
  reportId: string | null;
  securityScore: number | null;
  vulnerabilityCount: number | null;
  targetUrl: string | null;
}

export function listKeys(): KeyListItem[] {
  const rows = db.prepare(`
    SELECT k.*, r.id AS report_id, r.security_score AS score, r.target_url AS target_url, r.vulnerabilities AS vulns
    FROM audit_keys k LEFT JOIN audit_reports r ON r.audit_key_id = k.id
    ORDER BY k.created_at DESC
  `).all() as Record<string, unknown>[];
  return rows.map((r) => {
    const k = rowToKey(r);
    let vulnCount: number | null = null;
    try { vulnCount = r.vulns ? (JSON.parse(r.vulns as string) as unknown[]).length : null; } catch { vulnCount = null; }
    return {
      id: k.id, projectName: k.projectName, status: k.status, createdAt: k.createdAt, usedAt: k.usedAt,
      keyMasked: maskHint(k.keyHint),
      reportId: (r.report_id as string | null) ?? null,
      securityScore: (r.score as number | null) ?? null,
      vulnerabilityCount: vulnCount,
      targetUrl: (r.target_url as string | null) ?? null,
    };
  });
}

export function setKeyStatus(id: string, status: KeyStatus, usedAt: string | null = null): void {
  db.prepare("UPDATE audit_keys SET status = ?, used_at = COALESCE(?, used_at) WHERE id = ?").run(status, usedAt, id);
}

export function saveReport(report: ScanReportData): void {
  db.prepare(`
    INSERT INTO audit_reports (id, audit_key_id, target_url, security_score, discovered_endpoints, vulnerabilities, passed_checks, checks_run, ai_provider, created_at, executive_summary, attack_chain, remediation_order)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    report.id, report.auditKeyId, report.targetUrl, report.securityScore,
    JSON.stringify(report.discoveredEndpoints), JSON.stringify(report.vulnerabilities),
    JSON.stringify(report.passedChecks), report.checksRun, report.aiProvider, report.createdAt,
    report.executiveSummary ?? null,
    report.attackChain ? JSON.stringify(report.attackChain) : null,
    report.remediationOrder ? JSON.stringify(report.remediationOrder) : null,
  );
}

export function getReportByKeyId(keyId: string): ScanReportData | null {
  const r = db.prepare("SELECT * FROM audit_reports WHERE audit_key_id = ? ORDER BY created_at DESC LIMIT 1").get(keyId) as Record<string, unknown> | undefined;
  if (!r) return null;
  return {
    id: r.id as string,
    auditKeyId: r.audit_key_id as string,
    targetUrl: r.target_url as string,
    securityScore: r.security_score as number,
    discoveredEndpoints: JSON.parse(r.discovered_endpoints as string),
    vulnerabilities: JSON.parse(r.vulnerabilities as string),
    executiveSummary: (r.executive_summary as string | null) ?? undefined,
    attackChain: r.attack_chain ? (JSON.parse(r.attack_chain as string) as string[]) : undefined,
    remediationOrder: r.remediation_order ? (JSON.parse(r.remediation_order as string) as string[]) : undefined,
    passedChecks: JSON.parse((r.passed_checks as string) || "[]"),
    checksRun: r.checks_run as number,
    aiProvider: r.ai_provider as string,
    createdAt: r.created_at as string,
  };
}

export function newId(): string { return randomUUID(); }
