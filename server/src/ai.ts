import type { RawFinding, Severity, Vulnerability } from "./types.js";

export interface AiAnalysis {
  securityScore: number;
  vulnerabilities: Vulnerability[];
  aiProvider: string;
}

const PENALTY: Record<Severity, number> = { CRITICAL: 22, HIGH: 12, MEDIUM: 6, LOW: 3 };

export function localScore(findings: RawFinding[]): number {
  const penalty = findings.reduce((s, f) => s + PENALTY[f.severity], 0);
  return Math.max(5, Math.min(98, 100 - penalty));
}

const CWE: Record<RawFinding["type"], string> = {
  "rate-limit": "CWE-307",
  "broken-access": "CWE-862",
  sqli: "CWE-89",
  headers: "CWE-693",
  cors: "CWE-942",
  hsts: "CWE-319",
};

function localVuln(f: RawFinding): Vulnerability {
  const ep = f.endpoint;
  const base: Vulnerability = {
    ref: f.ref, title: f.title, severity: f.severity, endpoint: ep, method: f.method,
    cwe: CWE[f.type], attackVector: "", evidence: f.evidence, businessImpact: "",
    vulnerableCodeExample: "", patchedCode: "",
  };
  switch (f.type) {
    case "rate-limit":
      base.attackVector = `The scanner sent ${f.evidence.requests ?? 15} rapid invalid login requests to ${f.method} ${ep} (${f.evidence.payload ?? ""}). Responses were ${f.evidence.statusCodes.join(", ")} — credential checks were processed at full speed with no HTTP 429, account lockout, or CAPTCHA.`;
      base.businessImpact = "An attacker can brute-force passwords, credential-stuff leaked lists, or guess OTPs at network speed. Weak or reused passwords fall quickly, leading to account takeover — typically of admin accounts first.";
      base.vulnerableCodeExample = `// ${routeFile(ep)} — no throttling middleware\napp.post('${ep}', async (req, res) => {\n  const user = await db.user.findByEmail(req.body.email);\n  const ok = user && await bcrypt.compare(req.body.password, user.hash);\n  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });\n  return res.json({ token: sign(user) });\n});`;
      base.patchedCode = `import rateLimit from 'express-rate-limit';\n\nconst authLimiter = rateLimit({\n  windowMs: 15 * 60 * 1000, // 15 minutes\n  limit: 5,               // 5 attempts per IP per window\n  standardHeaders: 'draft-8',\n  legacyHeaders: false,\n  message: { error: 'Too many attempts. Try again later.' },\n});\n\napp.post('${ep}', authLimiter, async (req, res) => {\n  const user = await db.user.findByEmail(req.body.email);\n  const ok = user && await bcrypt.compare(req.body.password, user.hash);\n  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });\n  return res.json({ token: sign(user) });\n});`;
      break;
    case "broken-access":
      base.attackVector = `The scanner requested ${f.method} ${ep} with no Authorization header and no cookies. The server responded ${f.evidence.statusCodes.join(", ")} with live JSON data: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "Anyone on the internet can read this data — user lists, orders, exports or admin records — without logging in. Expect privacy breaches, enumeration for phishing, and regulatory exposure.";
      base.vulnerableCodeExample = `// no auth middleware on this route\napp.get('${ep}', async (req, res) => {\n  const rows = await db.query();\n  return res.json(rows); // reachable by anyone\n});`;
      base.patchedCode = `import { requireAuth, requireRole } from './middleware/auth.js';\n\n// 1) require a valid Bearer token, 2) require the right role\napp.get('${ep}', requireAuth, requireRole('admin'), async (req, res) => {\n  const rows = await db.query();\n  return res.json(rows);\n});\n\n// middleware/auth.ts\n// export function requireAuth(req, res, next) {\n//   const token = req.headers.authorization?.replace('Bearer ', '');\n//   try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }\n//   catch { return res.status(401).json({ error: 'Unauthorized' }); }\n// }`;
      break;
    case "sqli":
      base.attackVector = `The scanner sent an error-inducing payload (${f.evidence.payload ?? `GET ${ep}`}). Instead of a sanitized 400, the server returned ${f.evidence.statusCodes.join(", ")} leaking: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "Database error leakage confirms unsanitized input reaches the query layer. With further probing, an attacker can extract or modify the entire database — users, password hashes and payment data included.";
      base.vulnerableCodeExample = `app.get('${ep}', async (req, res) => {\n  const id = req.query.id;\n  const rows = await db.query(\`SELECT * FROM items WHERE id = \${id}\`); // concatenated!\n  return res.json(rows);\n});`;
      base.patchedCode = `app.get('${ep}', async (req, res) => {\n  // validate + bind parameters — never concatenate input into SQL\n  const id = Number(req.query.id);\n  if (!Number.isInteger(id) || id < 1)\n    return res.status(400).json({ error: 'Invalid id' });\n  const rows = await db.query('SELECT id, name, price FROM items WHERE id = ?', [id]);\n  return res.json(rows); // + global error handler returns generic 500s, no stack traces\n});`;
      break;
    case "headers":
      base.attackVector = `GET / responses are missing security headers. Evidence: ${f.evidence.detail ?? ""}`;
      base.businessImpact = "Without CSP and X-Frame-Options, your pages can be framed for clickjacking and are more exposed to XSS payload execution in browsers.";
      base.vulnerableCodeExample = `// no security headers middleware\nconst app = express();\napp.use(express.json());\n// responses ship without CSP / X-Frame-Options`;
      base.patchedCode = `import helmet from 'helmet';\n\nconst app = express();\napp.use(helmet({\n  contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], frameAncestors: ["'none'"] } },\n  frameguard: { action: 'deny' },     // X-Frame-Options: DENY\n  hsts: { maxAge: 31536000, includeSubDomains: true },\n}));\napp.use(express.json());`;
      break;
    case "cors":
      base.attackVector = `Cross-origin probe result: ${f.evidence.detail ?? ""} (${f.evidence.payload ?? ""})`;
      base.businessImpact = "If any site can make credentialed browser requests to your API, a malicious page visited by a logged-in user can read their orders/profile/messages.";
      base.vulnerableCodeExample = `app.use(cors({ origin: '*', credentials: true })); // reflects/wildcards everything`;
      base.patchedCode = `const ALLOWED = ['https://app.example.com', 'https://admin.example.com'];\napp.use(cors({\n  origin: (origin, cb) => !origin || ALLOWED.includes(origin)\n    ? cb(null, true) : cb(new Error('CORS: origin not allowed')),\n  credentials: true,\n}));`;
      break;
    case "hsts":
      base.attackVector = `GET / response had no Strict-Transport-Security header (${f.evidence.detail ?? ""})`;
      base.businessImpact = "In production over HTTPS, missing HSTS allows protocol-downgrade / SSL-stripping attacks on first visit.";
      base.vulnerableCodeExample = `// no HSTS — helmet() not installed/configured`;
      base.patchedCode = `import helmet from 'helmet';\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));`;
      break;
  }
  return base;
}

function routeFile(ep: string): string {
  const seg = ep.split("/").filter(Boolean)[1] || "auth";
  return `src/routes/${seg}.ts`;
}

export function localAnalysis(findings: RawFinding[]): AiAnalysis {
  return {
    securityScore: localScore(findings),
    vulnerabilities: findings.map(localVuln),
    aiProvider: "local-fallback (set GEMINI_API_KEY for Gemini AI patches)",
  };
}

const SYSTEM_PROMPT = `You are an Application Security Architect analyzing real scanner findings from DebugHunter AI.
You receive raw technical findings produced by live HTTP probes against a realrunning app: endpoint, method, exact payloads sent, HTTP status codes received, response snippets, and detected middleware.
For EVERY finding, return one vulnerability object with:
- ref: echo the input ref exactly
- title: clear concise vulnerability title
- severity: CRITICAL | HIGH | MEDIUM | LOW (keep the input severity unless evidence strongly suggests otherwise)
- endpoint, method: echo input
- cwe: the correct CWE id
- attackVector: exact explanation of how the scanner bypassed/probed it, including method, path, payload and response received
- businessImpact: plain-English consequence for the business
- vulnerableCodeExample: realistic short Express/TypeScript snippet showing the insecure pattern that causes this finding
- patchedCode: exact production-ready fixed Express/TypeScript code (e.g. express-rate-limit for brute force, auth middleware for broken access control, parameterized queries for SQLi/NoSQLi, helmet()/CORS allowlist for headers/CORS). Code only, no markdown fences inside the string.
Also compute securityScore 0-100: start at 100, subtract roughly CRITICAL 20-25, HIGH 10-15, MEDIUM 5-8, LOW 2-4, floor at 5. If no findings, score 95-98.
Output ONLY JSON matching the requested schema.`;

interface GeminiOut {
  securityScore: number;
  vulnerabilities: Array<Partial<Vulnerability>>;
}

export async function analyzeWithAI(findings: RawFinding[]): Promise<AiAnalysis> {
  const apiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
  if (!apiKey) return localAnalysis(findings);
  // Model fallback chain: some models are retired for new API keys (e.g. gemini-2.5-flash),
  // so try the configured model first, then known current alternatives.
  const candidates = [...new Set([process.env.GEMINI_MODEL, "gemini-3.5-flash-lite", "gemini-2.5-flash"].filter(Boolean) as string[])];
  let lastError: unknown = null;
  for (const model of candidates) {
    try {
      const parsed = await callGemini(apiKey, model, findings);
      return finalizeGemini(parsed, findings, model);
    } catch (err) {
      lastError = err;
      console.error(`[ai] Gemini model ${model} failed, trying next:`, err instanceof Error ? err.message : err);
    }
  }
  console.error("[ai] all Gemini models failed, using local analyst:", lastError instanceof Error ? lastError.message : lastError);
  return localAnalysis(findings);
}

async function callGemini(apiKey: string, model: string, findings: RawFinding[]): Promise<GeminiOut> {
    const { GoogleGenAI } = await import("@google/genai");
    const ai = new GoogleGenAI({ apiKey });
    const resp = await ai.models.generateContent({
      model,
      contents: [{
        role: "user",
        parts: [{ text: `Analyze these real scanner findings (JSON):\n${JSON.stringify(findings, null, 2)}` }],
      }],
      config: {
        systemInstruction: SYSTEM_PROMPT,
        responseMimeType: "application/json",
      },
    });
    const text = resp.text ?? "";
    const parsed = JSON.parse(text) as GeminiOut;
    if (!parsed || !Array.isArray(parsed.vulnerabilities)) throw new Error("malformed Gemini output");
    return parsed;
}

function finalizeGemini(parsed: GeminiOut, findings: RawFinding[], model: string): AiAnalysis {
    // Merge with raw findings by ref; fall back to local templates for anything missing.
    const local = localAnalysis(findings);
    const vulnerabilities = findings.map((f) => {
      const g = parsed.vulnerabilities.find((v) => v.ref === f.ref);
      const l = local.vulnerabilities.find((v) => v.ref === f.ref) ?? localVuln(f);
      if (!g) return l;
      return {
        ref: f.ref,
        title: g.title || l.title,
        severity: (g.severity as Severity) || f.severity,
        endpoint: f.endpoint,
        method: f.method,
        cwe: g.cwe || l.cwe,
        attackVector: g.attackVector || l.attackVector,
        evidence: f.evidence,
        businessImpact: g.businessImpact || l.businessImpact,
        vulnerableCodeExample: g.vulnerableCodeExample || l.vulnerableCodeExample,
        patchedCode: g.patchedCode || l.patchedCode,
      };
    });
    const score = typeof parsed.securityScore === "number" && parsed.securityScore >= 0 && parsed.securityScore <= 100
      ? Math.round(parsed.securityScore)
      : local.securityScore;
    return { securityScore: score, vulnerabilities, aiProvider: `gemini (${model})` };
}
