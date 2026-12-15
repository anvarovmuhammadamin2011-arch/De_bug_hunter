export type KeyStatus = "READY" | "SCANNING" | "EXPIRED";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface DiscoveredRoute {
  method: string;
  path: string;
  middlewares: string[];
}

export interface HandshakeBody {
  baseUrl: string;
  routes: DiscoveredRoute[];
  headersConfig?: Record<string, string>;
}

export interface AuditKeyRow {
  id: string;
  /** SHA-256 hash of the secret key (never the plaintext). */
  key: string;
  /** First 14 chars of the plaintext key, for masked display only. */
  keyHint: string | null;
  userId: string | null;
  verifyOf?: string | null;
  projectName: string;
  status: KeyStatus;
  createdAt: string;
  usedAt: string | null;
}

export interface Evidence {
  payload?: string;
  requests?: number;
  durationMs?: number;
  statusCodes: number[];
  responseSnippet?: string;
  detail?: string;
}

/**
 * confirmed = observed by a live HTTP probe (runtime evidence)
 * potential = static code pattern (not executed/verified against a running app)
 * demo      = found inside an intentional demo/fixture/vulnerable-app folder; not real risk, excluded from score
 */
export type Confidence = "confirmed" | "potential" | "demo";

export interface RawFinding {
  ref: string;
  type: "rate-limit" | "broken-access" | "sqli" | "headers" | "cors" | "hsts" | "discovery" | "xss" | "error-leak" | "jwt" | "cookie" | "fingerprint" | "ssrf" | "static-code" | "attack";
  /** 120-catalog technique id (1-120) when this finding came from the attack suite. */
  attackId?: number;
  /** Optional concrete fix hint (used by the local analyst for static-code findings). */
  patchHint?: string;
  /** Per-rule CWE id; falls back to the type default when omitted. */
  cwe?: string;
  /** How strongly the finding is verified (see Confidence). */
  confidence?: Confidence;
  title: string;
  severity: Severity;
  method: string;
  endpoint: string;
  evidence: Evidence;
  middlewares: string[];
}

export interface Vulnerability {
  ref: string;
  type: string;
  /** 120-catalog technique id (1-120) when known. */
  attackId?: number;
  title: string;
  severity: Severity;
  endpoint: string;
  method: string;
  cwe: string;
  confidence?: Confidence;
  attackVector: string;
  evidence: Evidence;
  businessImpact: string;
  vulnerableCodeExample: string;
  patchedCode: string;
}

export interface ScanReportData {
  id: string;
  auditKeyId: string;
  targetUrl: string;
  securityScore: number;
  discoveredEndpoints: DiscoveredRoute[];
  vulnerabilities: Vulnerability[];
  executiveSummary?: string;
  attackChain?: string[];
  remediationOrder?: string[];
  passedChecks: string[];
  checksRun: number;
  /** 120-technique catalog coverage for this scan (how many were auto-testable). */
  attackCoverage?: { catalog: number; active: number; passive: number; manual: number; confirmed: number };
  aiProvider: string;
  createdAt: string;
}

export type StepStatus = "pending" | "running" | "done" | "error";
export interface ScanStep { id: string; label: string; status: StepStatus; detail?: string }
export interface ScanLog { ts: string; level: "info" | "ok" | "warn" | "crit"; text: string }

export interface ScanState {
  keyId: string;
  status: KeyStatus;
  steps: ScanStep[];
  logs: ScanLog[];
  report: ScanReportData | null;
  error?: string;
}
