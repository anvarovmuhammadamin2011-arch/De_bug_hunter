// Dev: Vite on :5173 talks to the backend on :4000 (or VITE_API_URL).
// Production build (single-service deploy, e.g. Render): API is same-origin.
const API_BASE =
  (import.meta.env.VITE_API_URL as string | undefined) ||
  (import.meta.env.DEV ? "http://127.0.0.1:4000" : window.location.origin);

export type KeyStatus = "READY" | "SCANNING" | "EXPIRED";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface KeyListItem {
  id: string;
  userId?: string | null;
  projectName: string;
  status: KeyStatus;
  createdAt: string;
  usedAt: string | null;
  keyMasked: string;
  reportId: string | null;
  securityScore: number | null;
  vulnerabilityCount: number | null;
  targetUrl: string | null;
}

export interface GeneratedKey {
  id: string;
  key: string;
  status: KeyStatus;
  projectName: string;
  createdAt: string;
  integration: { install: string; code: string; note: string };
}

export interface DiscoveredRoute { method: string; path: string; middlewares: string[] }

export interface GithubRepo {
  id: number;
  name: string;
  fullName: string;
  description: string;
  language: string | null;
  isPrivate: boolean;
  htmlUrl: string;
  homepage: string | null;
  cloneUrl: string;
  defaultBranch: string;
  pushedAt: string | null;
  updatedAt: string | null;
  stars: number;
  forks: number;
  archived: boolean;
  fork: boolean;
}

export interface Evidence {
  payload?: string;
  requests?: number;
  durationMs?: number;
  statusCodes: number[];
  responseSnippet?: string;
  detail?: string;
}

export interface Vulnerability {
  ref: string;
  type?: string;
  title: string;
  severity: Severity;
  endpoint: string;
  method: string;
  cwe: string;
  /** 120-technique catalog id (1–120) when the finding came from the attack suite. */
  attackId?: number;
  /** confirmed = live HTTP probe evidence · potential = static code pattern · demo = intentional demo/fixture (not scored) */
  confidence?: "confirmed" | "potential" | "demo";
  attackVector: string;
  evidence: Evidence;
  businessImpact: string;
  vulnerableCodeExample: string;
  patchedCode: string;
}

export interface ScanReport {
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
  attackCoverage?: { catalog: number; active: number; passive: number; manual: number; confirmed: number };
  aiProvider: string;
  createdAt: string;
}

export interface ScanStep { id: string; label: string; status: "pending" | "running" | "done" | "error"; detail?: string }
export interface ScanLog { ts: string; level: "info" | "ok" | "warn" | "crit"; text: string }

export interface ScanStatus {
  keyId: string;
  status: KeyStatus;
  keyMasked: string;
  projectName: string;
  steps: ScanStep[];
  logs: ScanLog[];
  report: ScanReport | null;
  error: string | null;
}

const TOKEN_KEY = "dh_token";
export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* private mode */ }
}

export interface AuthUser { id: string; email: string; name: string | null; githubConnected?: boolean; ciTokenSet?: boolean }

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  const token = getToken();
  // Only login/register are anonymous; /api/auth/me MUST send the bearer token.
  const isAnonymousAuth = path.startsWith("/api/auth/login") || path.startsWith("/api/auth/register");
  if (token && !isAnonymousAuth) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${API_BASE}${path}`, { headers, ...init });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (res.status === 401 && !isAnonymousAuth) {
    setToken(null);
    window.dispatchEvent(new Event("dh:unauthorized"));
  }
  if (!res.ok) {
    throw new Error(String(body.error ?? `Request failed (${res.status})`));
  }
  return body as T;
}

export interface UrlFinding {
  category: string; title: string; severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"; cwe: string;
  method: string; endpoint: string; param: string; payload: string; evidence: string; fix: string;
}
export interface UrlScanJob {
  id: string; url: string; status: "QUEUED" | "RUNNING" | "DONE" | "FAILED"; startedAt: string; finishedAt?: string;
  progress: { sent: number; budget: number; probesInBank: number; routes: number };
  findings: UrlFinding[]; notes: string[]; error?: string;
}

export interface DomainView {
  id: string; host: string; verified: boolean; verifiedAt: string | null;
  token: string; verifyUrl: string; fileContent: string;
}

export const api = {
  base: API_BASE,
  health: () => req<{ ok: boolean; ai: string; model: string }>("/health"),
  register: (email: string, password: string, name: string | null, acceptTerms: boolean) =>
    req<{ token: string; user: AuthUser; trialKey?: { id: string; key: string; keyMasked: string } }>("/api/auth/register", { method: "POST", body: JSON.stringify({ email, password, name, acceptTerms }) }),
  login: (email: string, password: string) =>
    req<{ token: string; user: AuthUser }>("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  me: () => req<{ user: AuthUser | null }>("/api/auth/me"),
  generateCiToken: () => req<{ token: string }>("/api/ci/token", { method: "POST", body: "{}" }),
  revokeCiToken: () => req<{ revoked: boolean }>("/api/ci/token", { method: "DELETE" }),
  deleteKey: (keyId: string) => req<{ deleted: boolean }>(`/api/keys/${encodeURIComponent(keyId)}`, { method: "DELETE" }),
  generateKey: (projectName: string) =>
    req<GeneratedKey>("/api/keys/generate", { method: "POST", body: JSON.stringify({ projectName }) }),
  listKeys: async (): Promise<KeyListItem[]> => {
    const r = await req<{ keys: KeyListItem[] }>("/api/keys");
    return r.keys;
  },
  scanStatus: (keyId: string) => req<ScanStatus>(`/api/scans/${encodeURIComponent(keyId)}/status`),
  externalScan: (targetUrl: string) =>
    req<{ keyId: string; key: string; keyMasked: string; status: KeyStatus; targetUrl: string }>("/api/scans/external", {
      method: "POST", body: JSON.stringify({ targetUrl }),
    }),
  urlScanStart: (url: string, confirmAuthorized: boolean) =>
    req<{ id: string; status: string; url: string }>("/api/url-scan", {
      method: "POST", body: JSON.stringify({ url, confirmAuthorized }),
    }),
  urlScanStatus: (id: string) => req<UrlScanJob>(`/api/url-scan/${encodeURIComponent(id)}`),
  domains: () => req<{ domains: DomainView[] }>("/api/domains"),
  addDomain: (host: string) => req<DomainView>("/api/domains", { method: "POST", body: JSON.stringify({ host }) }),
  verifyDomain: (id: string) => req<DomainView>(`/api/domains/${encodeURIComponent(id)}/verify`, { method: "POST", body: "{}" }),
  verifyScan: (keyId: string) =>
    req<{ keyId: string; key: string; verifyOf: string; onlyTypes: string[]; targetUrl: string; status: KeyStatus }>(`/api/scans/${encodeURIComponent(keyId)}/verify`, { method: "POST", body: "{}" }),
  createGitHubPR: (args: { repo: string; token: string; files: { path: string; content: string }[]; title?: string }) =>
    fetch(`${API_BASE}/api/github/pr`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${getToken() ?? ""}`, "x-github-token": args.token },
      body: JSON.stringify({ repo: args.repo, files: args.files, title: args.title }),
    }).then(async (r) => {
      const b = (await r.json().catch(() => ({}))) as Record<string, unknown>;
      if (!r.ok) throw new Error(String(b.error ?? `GitHub PR failed (${r.status})`));
      return b as { prUrl: string; branch: string; number: number };
    }),
  githubRepos: () =>
    req<{ repos: GithubRepo[]; count: number; connected?: boolean; expired?: boolean; message?: string }>("/api/github/repos"),
  attackCatalog: () =>
    req<{ total: number; active: number; passive: number; manual: number; attacks: Array<{ id: number; name: string; category: string; severity: Severity; cwe: string; mode: string }> }>("/api/attacks/catalog"),
  // "Loyihani tekshirish": full audit of a GitHub repo, run entirely
  // server-side (static source analysis + full live DAST when a live URL is
  // available — repo homepage or the user-supplied one).
  githubScan: (fullName: string, liveUrl?: string) =>
    req<{ keyId: string; status: KeyStatus; statusUrl: string; targetUrl: string }>("/api/github/scan", {
      method: "POST", body: JSON.stringify({ fullName, liveUrl: liveUrl || undefined }),
    }),
  passiveScan: (targetUrl: string) =>
    req<{ keyId: string; key: string; keyMasked: string; status: KeyStatus; targetUrl: string }>("/api/scans/passive", {
      method: "POST", body: JSON.stringify({ targetUrl }),
    }),
  runDemoScan: (projectName: string) =>
    req<{ keyId: string; key: string; keyMasked: string; baseUrl: string; demoPort: number; status: KeyStatus }>("/api/demo/run-scan", {
      method: "POST", body: JSON.stringify({ projectName }),
    }),
};

export function formatDate(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }) + " · " +
      d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  } catch { return iso; }
}
