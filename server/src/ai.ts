import type { RawFinding, Severity, Vulnerability } from "./types.js";

export interface AiAnalysis {
  securityScore: number;
  vulnerabilities: Vulnerability[];
  aiProvider: string;
  executiveSummary?: string;
  attackChain?: string[];
  remediationOrder?: string[];
}

const PENALTY: Record<Severity, number> = { CRITICAL: 22, HIGH: 12, MEDIUM: 6, LOW: 3 };

export function localScore(findings: RawFinding[]): number {
  // Intentional demo/fixture findings (confidence === "demo") never affect the score.
  const penalty = findings.filter((f) => f.confidence !== "demo").reduce((s, f) => s + PENALTY[f.severity], 0);
  return Math.max(5, Math.min(98, 100 - penalty));
}

const CWE: Record<RawFinding["type"], string> = {
  "rate-limit": "CWE-307",
  "broken-access": "CWE-862",
  sqli: "CWE-89",
  headers: "CWE-693",
  cors: "CWE-942",
  hsts: "CWE-319",
  discovery: "CWE-200",
  xss: "CWE-79",
  "error-leak": "CWE-209",
  jwt: "CWE-347",
  cookie: "CWE-614",
  fingerprint: "CWE-200",
  ssrf: "CWE-918",
  "static-code": "CWE-693",
  attack: "CWE-693",
};

function localVuln(f: RawFinding): Vulnerability {
  const ep = f.endpoint;
  const base: Vulnerability = {
    ref: f.ref, type: f.type, title: f.title, severity: f.severity, endpoint: ep, method: f.method,
    cwe: f.cwe ?? CWE[f.type],
    attackId: f.attackId,
    confidence: f.confidence ?? (f.type === "static-code" ? "potential" : "confirmed"),
    attackVector: "", evidence: f.evidence, businessImpact: "",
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
    case "discovery":
      base.attackVector = `Discovery probing requested GET ${ep} and received HTTP ${f.evidence.statusCodes.join(", ")} with sensitive content: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "Exposed config, API specs, metrics or source-control files hand attackers a map of your system — secrets, internal routes and versions — for targeted follow-up attacks.";
      base.vulnerableCodeExample = `// sensitive files/endpoints are web-reachable\napp.use(express.static('public')); // contains .env, specs, metrics\napp.get('/metrics', (_req, res) => res.send(prometheusMetrics)); // no auth`;
      base.patchedCode = `// 1) never serve config/source files from the web root\napp.use(express.static('public', { dotfiles: 'deny', index: false }));\n// 2) gate operational endpoints behind auth + network rules\nimport { requireAuth } from './middleware/auth.js';\napp.get('/metrics', requireAuth, (_req, res) => res.send(prometheusMetrics));\n// 3) in production put API docs behind auth or disable them (swagger-ui-express in dev only)`;
      break;
    case "xss":
      base.attackVector = `The scanner sent ${f.evidence.payload ?? `GET ${ep}`} and the payload came back VERBATIM in the HTTP ${f.evidence.statusCodes.join(", ")} response: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "An attacker crafts a link with a malicious query; when a victim (possibly an admin) opens it, the script runs in their browser in your origin — stealing sessions/tokens and performing actions as them.";
      base.vulnerableCodeExample = `app.get('${ep}', (req, res) => {\n  res.type('html').send(\`<h1>Results for: \${req.query.q}</h1>\`); // unescaped reflection!\n});`;
      base.patchedCode = `import DOMPurify from 'isomorphic-dompurify';\n\napp.get('${ep}', (req, res) => {\n  const q = DOMPurify.sanitize(String(req.query.q ?? ''), { ALLOWED_TAGS: [] });\n  res.type('html').send(\`<h1>Results for: \${q}</h1>\`); // encoded text, never raw HTML\n});\n// Rule: user input is rendered as TEXT (auto-escaped by your templating),\n// never concatenated into HTML. Add a strict CSP via helmet() as defense-in-depth.`;
      break;
    case "error-leak":
      base.attackVector = `Malformed input (${f.evidence.payload ?? ep}) produced HTTP ${f.evidence.statusCodes.join(", ")} containing a stack trace: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "Stack traces disclose file paths, function names, library versions and schema hints — a free roadmap that lets attackers aim the exact exploit for your stack.";
      base.vulnerableCodeExample = `app.use((err, req, res, next) => {\n  res.status(500).json({ error: err.message, stack: err.stack }); // ← leaks internals\n});`;
      base.patchedCode = `app.use((err, req, res, next) => {\n  console.error(err); // full detail stays server-side (logs/Sentry)\n  res.status(500).json({ error: 'Internal server error', ref: err.id });\n});\n// + validate input with zod/joi so malformed requests get a clean 400, not a 500`;
      break;
    case "jwt":
      base.attackVector = `Deep analysis inspected real JWTs observed in responses (${f.evidence.payload ?? "token"}). Finding: ${f.evidence.detail ?? ""}`;
      base.businessImpact = "A recoverable signing secret means anyone can mint tokens for any user — including admins — with arbitrary roles and expiry. Account takeover without ever knowing a password.";
      base.vulnerableCodeExample = `const SECRET = 'secret'; // weak, guessable, committed to git?\nconst token = jwt.sign({ sub: user.id, role: user.role }, SECRET); // no exp`;
      base.patchedCode = `import { randomBytes } from 'node:crypto';\n// ≥32 random bytes from your secret manager / env, never in code\nconst SECRET = process.env.JWT_SECRET;\nif (!SECRET || SECRET.length < 32) throw new Error('JWT_SECRET missing or too weak');\nconst token = jwt.sign({ sub: user.id, role: user.role }, SECRET, { expiresIn: '15m', algorithm: 'HS256' });\njwt.verify(token, SECRET, { algorithms: ['HS256'] }); // never accept alg=none`;
      break;
    case "cookie":
      base.attackVector = `Cookie audit across probe responses found hardening gaps: ${f.evidence.detail ?? ""}`;
      base.businessImpact = "Session cookies readable from JavaScript (missing HttpOnly) can be stolen by any XSS; without Secure they may leak over plain HTTP. One script bug becomes full session hijack.";
      base.vulnerableCodeExample = `res.cookie('session', id); // no flags at all`;
      base.patchedCode = `res.cookie('session', id, {\n  httpOnly: true,   // JS cannot read it\n  secure: true,     // HTTPS only\n  sameSite: 'lax',\n  path: '/',\n});`;
      break;
    case "ssrf":
      base.attackVector = `Server-side request probe evidence: ${f.evidence.payload ?? ep} → HTTP ${f.evidence.statusCodes.join(", ")}. ${f.evidence.detail ?? ""} Response: ${f.evidence.responseSnippet ?? ""}`;
      base.businessImpact = "Server-Side Request Forgery / open-redirect flaws let attackers make the server fetch internal URLs (cloud metadata, internal services) or bounce victims to phishing sites from your trusted domain — a classic path to full infrastructure compromise.";
      base.vulnerableCodeExample = `app.get('${ep}', async (req, res) => {\n  const target = req.query.url; // ← fully user-controlled\n  const data = await fetch(target).then(r => r.text());\n  return res.send(data); // server fetches ANY url, incl. 169.254.169.254\n});`;
      base.patchedCode = `import { URL } from 'node:url';\n\nconst ALLOWED_HOSTS = new Set(['images.example-cdn.com']);\napp.get('${ep}', async (req, res) => {\n  let target: URL;\n  try { target = new URL(String(req.query.url ?? '')); } catch { return res.status(400).json({ error: 'Invalid url' }); }\n  if (!ALLOWED_HOSTS.has(target.hostname)) return res.status(400).json({ error: 'Host not allowed' });\n  // + resolve DNS and reject private/reserved IPs (SSRF guard), disable redirects to private hosts\n  const data = await fetch(target, { redirect: 'error' }).then(r => r.text());\n  return res.type('text').send(data);\n});`;
      break;
    case "fingerprint":
      base.attackVector = f.evidence.detail ?? `Response headers disclose the technology stack.`;
      base.businessImpact = "Exact framework/version advertising helps attackers select working exploits and fingerprint your stack in mass scans. Low alone, useful as recon for chained attacks.";
      base.vulnerableCodeExample = `// Express default\n// X-Powered-By: Express`;
      base.patchedCode = `app.disable('x-powered-by');\n// + strip/standardize the Server header at your reverse proxy (nginx/Cloudflare)`;
      break;
    case "attack":
      // 120-catalog technique confirmed by a canary/differential probe.
      base.attackVector = `Catalog technique #${f.attackId ?? "?"} was confirmed live: ${f.evidence.payload ?? `${f.method} ${ep}`} → HTTP ${f.evidence.statusCodes.join(", ") || "—"}. ${f.evidence.detail ?? ""} Evidence: ${f.evidence.responseSnippet ?? "(see detail)"}`;
      base.businessImpact = "This technique was not guessed from patterns — the scanner's probe produced measurable proof (error signature, computed canary, stable differential, or persisted response) on this endpoint. Treat it as exploitable until the input-handling flaw behind it is fixed and a re-scan comes back clean.";
      base.vulnerableCodeExample = `// ${f.title}\n// User input reaches an unsafe sink on ${f.method} ${ep}:\n//   const input = req.query.id ?? req.body; // never validated/parameterized\n//   sink(input); // ← query / template / shell / filesystem / redirect sink`;
      base.patchedCode = `// Fix at the sink for ${ep}: validate + parameterize, never concatenate.\n// 1) Allow-list / type-check every input (zod/joi schemas at the route edge).\n// 2) SQL/NoSQL: bound parameters only. Templates/EL: never render user\n//    input as template source. Shell: execFile with an argv array, no shell.\n//    Files: resolve inside an allow-listed base dir and reject ../ escapes.\n//    Redirects: allow-list relative paths / trusted hosts only.\n// 3) Re-scan with a fresh key to verify the technique no longer confirms.`;
      break;
    case "static-code":
      // Source-level finding from the GitHub repo audit: endpoint is file:line,
      // the snippet is the offending code (secrets redacted) from the repo.
      base.attackVector = f.evidence.detail ?? `Static analysis flagged ${ep}.`;
      base.businessImpact = "This pattern is present in committed source code, so it is exploitable by anyone who can reach the affected code path with attacker-controlled input — and, for secrets, by anyone who can read the repo.";
      base.vulnerableCodeExample = f.evidence.responseSnippet ?? "";
      base.patchedCode = f.patchHint ?? "// Remove the insecure pattern shown in the evidence and re-scan to verify.";
      break;
  }
  return base;
}

function routeFile(ep: string): string {
  const seg = ep.split("/").filter(Boolean)[1] || "auth";
  return `src/routes/${seg}.ts`;
}

const SEVERITY_ORDER: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

export function localDeepSynthesis(findings: RawFinding[]): { executiveSummary: string; attackChain: string[]; remediationOrder: string[] } {
  // Demo/fixture findings are never scored and never described as real risk.
  const real = findings.filter((f) => f.confidence !== "demo");
  const counts = (s: Severity) => real.filter((f) => f.severity === s).length;
  const crit = counts("CRITICAL"), high = counts("HIGH"), med = counts("MEDIUM"), low = counts("LOW");
  const staticOnly = real.length > 0 && real.every((f) => f.type === "static-code" || f.confidence === "potential");
  let executiveSummary: string;
  if (real.length === 0) {
    executiveSummary = "No issues were found by the checks that ran. Keep keys and dependencies rotated and re-scan after changes.";
  } else {
    const lead = staticOnly
      ? `Static source analysis found ${real.length} potential issue(s) (code patterns — not verified by live HTTP exploits): ${crit} critical, ${high} high, ${med} medium, ${low} low.`
      : `Deep scan confirmed ${real.length} issue(s): ${crit} critical, ${high} high, ${med} medium, ${low} low.`;
    const urgency = crit > 0
      ? "The most urgent risks are the critical findings below — fixing secret exposure, authentication and access-control gaps first closes the realistic paths to account takeover and data exposure."
      : high > 0
        ? "Start with the HIGH-severity findings below — they carry the most realistic path to data exposure or account takeover."
        : "No critical or high-severity issues were found; review the MEDIUM/LOW findings below and fix them in the suggested order.";
    executiveSummary = `${lead} ${urgency}`;
  }
  const chain: string[] = [];
  const byType = (t: RawFinding["type"]) => real.find((f) => f.type === t);
  if (byType("discovery")) chain.push(`Attacker maps the surface via exposed paths (${byType("discovery")!.endpoint}) and learns configs/APIs.`);
  if (byType("rate-limit")) chain.push(`Unguarded login (${byType("rate-limit")!.endpoint}) allows unlimited password guessing until an account falls.`);
  if (byType("broken-access")) chain.push(`Sensitive data is readable without valid auth (${byType("broken-access")!.endpoint}) — no account compromise needed for this path.`);
  if (byType("jwt")) chain.push("With a weak JWT secret, the attacker forges a token for any user/role and keeps access indefinitely (no exp).");
  if (byType("xss")) chain.push(`A crafted link executes script in a victim's browser (${byType("xss")!.endpoint}), enabling session theft and actions as the victim.`);
  if (byType("sqli")) chain.push(`Injection on ${byType("sqli")!.endpoint} escalates from error leakage to full database read/write.`);
  if (byType("cookie")) chain.push("Stolen session cookies (if any XSS lands) convert into durable sessions due to missing HttpOnly/Secure flags.");
  if (byType("static-code")) chain.push(`Source-level flaws were found in the committed code (${byType("static-code")!.endpoint}) — fix the CRITICAL/HIGH source findings first, then re-scan.`);
  if (!chain.length && real.length) chain.push(`Attacker exploits the top finding (${real[0].title}) as the entry point.`);
  if (real.length) chain.push("Impact: data exposure, account takeover and further lateral movement from the compromised position.");
  const remediationOrder = [...real].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]).map((f) => f.ref);
  return { executiveSummary, attackChain: chain, remediationOrder };
}

export function localAnalysis(findings: RawFinding[]): AiAnalysis {
  return {
    securityScore: localScore(findings),
    vulnerabilities: findings.map(localVuln),
    aiProvider: "local-fallback (set GEMINI_API_KEY for Gemini AI patches)",
    ...localDeepSynthesis(findings),
  };
}

const SYSTEM_PROMPT = `You are an Application Security Architect analyzing real scanner findings from DebugHunter AI.
You receive raw technical findings produced by live HTTP probes against a real running app: endpoint, method, exact payloads sent, HTTP status codes received, response snippets, and detected middleware. Some findings are STATIC code-analysis results from a GitHub repo audit instead (method "STATIC", endpoint is file:line, responseSnippet is the offending source line with secrets redacted, possibly with a patchHint) — for those, describe the code flaw at that location; never invent HTTP requests/responses for STATIC findings. Each finding may carry a "cwe" field (use it when present) and a "confidence" field ("confirmed" = live probe evidence, "potential" = static code pattern).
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
Additionally produce a DEEP synthesis across all findings:
- executiveSummary: 2-3 sentence plain-English risk summary for a tech lead (what can realistically happen first).
- attackChain: ordered list of short steps showing how an attacker would CHAIN these findings (recon → initial access → persistence/privilege → impact), referencing real endpoints. Skip steps that don't apply.
- remediationOrder: finding refs in the order they should be fixed (actively exploitable criticals first, then quick wins).
Output ONLY JSON matching the requested schema.`;

interface GeminiOut {
  securityScore: number;
  vulnerabilities: Array<Partial<Vulnerability>>;
  executiveSummary?: string;
  attackChain?: string[];
  remediationOrder?: string[];
}

export async function analyzeWithAI(allFindings: RawFinding[]): Promise<AiAnalysis> {
  // Intentional demo/fixture findings (confidence "demo") are excluded from AI
  // scoring/synthesis; they are appended afterwards for transparency only.
  const demoFindings = allFindings.filter((f) => f.confidence === "demo");
  const findings = allFindings.filter((f) => f.confidence !== "demo");
  const attachDemo = (res: AiAnalysis): AiAnalysis => {
    if (!demoFindings.length) return res;
    const demoVulns = demoFindings.map(localVuln);
    const note = `${demoFindings.length} intentional demo/fixture finding(s) are listed separately and excluded from the score.`;
    return {
      ...res,
      vulnerabilities: [...res.vulnerabilities, ...demoVulns],
      executiveSummary: res.executiveSummary ? `${res.executiveSummary} ${note}` : note,
    };
  };
  const apiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
  if (!apiKey) return attachDemo(localAnalysis(findings));
  // Model fallback chain: some models are retired for new API keys (e.g. gemini-2.5-flash),
  // so try the configured model first, then known current alternatives.
  const candidates = [...new Set([process.env.GEMINI_MODEL, "gemini-3.5-flash-lite", "gemini-2.5-flash"].filter(Boolean) as string[])];
  let lastError: unknown = null;
  for (const model of candidates) {
    try {
      const parsed = await callGemini(apiKey, model, findings);
      return attachDemo(finalizeGemini(parsed, findings, model));
    } catch (err) {
      lastError = err;
      console.error(`[ai] Gemini model ${model} failed, trying next:`, err instanceof Error ? err.message : err);
    }
  }
  console.error("[ai] all Gemini models failed, using local analyst:", lastError instanceof Error ? lastError.message : lastError);
  return attachDemo(localAnalysis(findings));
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
    const deep = localDeepSynthesis(findings);
    const validRefs = new Set(findings.map((f) => f.ref));
    const remediationOrder = Array.isArray(parsed.remediationOrder) && parsed.remediationOrder.filter((r) => validRefs.has(r)).length
      ? [...new Set(parsed.remediationOrder.filter((r) => validRefs.has(r))), ...deep.remediationOrder.filter((r) => !parsed.remediationOrder!.includes(r))]
      : deep.remediationOrder;
    const vulnerabilities = findings.map((f) => {
      const g = parsed.vulnerabilities.find((v) => v.ref === f.ref);
      const l = local.vulnerabilities.find((v) => v.ref === f.ref) ?? localVuln(f);
      if (!g) return l;
      return {
        ref: f.ref,
        type: f.type,
        title: g.title || l.title,
        severity: (g.severity as Severity) || f.severity,
        endpoint: f.endpoint,
        method: f.method,
        cwe: f.cwe || g.cwe || l.cwe,
        attackId: f.attackId,
        confidence: l.confidence,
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
    return {
      securityScore: score,
      vulnerabilities,
      aiProvider: `gemini (${model})`,
      executiveSummary: parsed.executiveSummary?.trim() || deep.executiveSummary,
      attackChain: Array.isArray(parsed.attackChain) && parsed.attackChain.length ? parsed.attackChain : deep.attackChain,
      remediationOrder,
    };
}
