import type { Confidence, DiscoveredRoute, RawFinding, Severity } from "./types.js";

/**
 * GitHub repo static (code-level) security audit — "Loyihani tekshirish".
 *
 * The user's GitHub projects usually cannot be probed over HTTP from here
 * (localhost / not deployed), so instead of asking them to clone the repo,
 * install an SDK and generate a key, the backend fetches the repo files via
 * the GitHub API (using the OAuth token stored server-side — it never leaves
 * the server) and analyses the SOURCE in place.
 *
 * FP discipline (same rules as the runtime scanner): only strong, specific
 * signals count — real-format secrets, SQL text concatenated with input,
 * unsafe HTML sinks, etc. Absence-style claims are scoped (whole-repo search)
 * and worded as "no X found in the scanned source", never as proof of safety.
 *
 * Anti-self-match: code-pattern rules run against a literal-masked view of the
 * source (stripNonCode) so pattern strings, titles, comments and patch examples
 * inside a scanner/library never register as findings. Rules that must inspect
 * string contents (secrets, SQL text, jwt literal secret, routes) check that
 * the match actually starts in code, not inside a string/comment/regex.
 */

export interface RepoFile { path: string; content: string }
export interface RepoLog { (level: "info" | "ok" | "warn" | "crit", text: string): void }

export interface RepoAnalysis {
  findings: RawFinding[];
  passedChecks: string[];
  checksRun: number;
  routes: DiscoveredRoute[];
  filesScanned: number;
  linesScanned: number;
}

interface RouteInfo extends DiscoveredRoute { file: string; line: number }

const SEV_ORDER: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const SKIP_DIR = /(^|\/)(\.git|node_modules|dist|build|vendor|coverage|\.next|out)(\/|$)/;
const CODE_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|rb|php|java|go|cs|kt|rs|html?|jinja2?|ejs|hbs|mustache)$/i;
const PLACEHOLDER = /^(your[_-]?|example|test[_-]?|demo|placeholder|change[_-]?me|replace[_-]?me|xxx+|todo|sample|dummy|fake|none|null|undefined|<|password123|admin123|secret123|letmein|changeme|default)/i;
// Intentional demo/fixture/vulnerable-app folders: findings are labeled "demo"
// and excluded from the score (they are planted targets, not real risk).
const DEMO_DIR = /(^|\/)(demo|demos|demo[-_]?vulnerable[-_a-z]*|vulnerable[-_]?app|examples?|fixtures?|mocks?|samples?|playground)(\/|$)/i;

/**
 * Replace the CONTENTS of comments, string/template literals and regex
 * literals with spaces, keeping every other character and newline at its
 * original index. Rules can then search real code without matching a
 * scanner's own pattern/rule strings, titles or documentation examples.
 */
export function stripNonCode(src: string): string {
  const out = src.split("");
  const n = src.length;
  const blank = (from: number, to: number) => {
    for (let k = from; k < to && k < n; k++) if (out[k] !== "\n" && out[k] !== "\r") out[k] = " ";
  };
  let i = 0;
  let prevCh = "";
  let prevWord = "";
  const regexAllowed = () => {
    if (!prevCh) return true;
    if ("(,=:[!&|?{};+-*%^~<>".includes(prevCh)) return true;
    return /^(return|case|typeof|throw|await|in|of|yield|delete|void|else|do)$/.test(prevWord);
  };
  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "/" && next === "/") {
      let j = i;
      while (j < n && src[j] !== "\n") j++;
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === "/" && next === "*") {
      let j = i + 2;
      while (j < n && !(src[j] === "*" && src[j + 1] === "/")) j++;
      const end = Math.min(n, j + 2);
      blank(i, end);
      i = end;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      let j = i + 1;
      let closed = false;
      while (j < n) {
        if (src[j] === "\\") { j += 2; continue; }
        if (src[j] === quote) { closed = true; j++; break; }
        if (quote !== "`" && (src[j] === "\n" || src[j] === "\r")) break;
        j++;
      }
      blank(i + 1, closed ? j - 1 : j);
      i = j;
      prevCh = closed ? quote : "";
      prevWord = "";
      continue;
    }
    if (ch === "/" && regexAllowed()) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n) {
        const c = src[j];
        if (c === "\\") { j += 2; continue; }
        if (c === "\n" || c === "\r") break;
        if (c === "[") inClass = true;
        else if (c === "]") inClass = false;
        else if (c === "/" && !inClass) { closed = true; j++; break; }
        j++;
      }
      if (closed) {
        blank(i + 1, j - 1);
        while (j < n && /[a-z]/i.test(src[j])) j++;
        i = j;
        prevCh = ")";
        prevWord = "";
        continue;
      }
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i;
      while (j < n && /[\w$]/.test(src[j])) j++;
      prevCh = src[j - 1];
      prevWord = src.slice(i, j);
      i = j;
      continue;
    }
    if (!/\s/.test(ch)) { prevCh = ch; prevWord = ""; }
    i++;
  }
  return out.join("");
}

function redact(line: string): string {
  return line
    .replace(/\b(AKIA[0-9A-Z]{6})[0-9A-Z]{10,}\b/g, "$1…REDACTED")
    .replace(/\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{6})[A-Za-z0-9_]{8,}\b/g, "$1…REDACTED")
    .replace(/\b(github_pat_[A-Za-z0-9_]{6})[A-Za-z0-9_]{8,}\b/g, "$1…REDACTED")
    .replace(/\b(sk-[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{12,}\b/g, "$1…REDACTED")
    .replace(/\b(xox[baprs]-[A-Za-z0-9-]{4})[A-Za-z0-9-]{8,}\b/g, "$1…REDACTED")
    .replace(/((?:password|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*["'])[^"']{4,}(["'])/gi, "$1••••••••$2")
    .replace(/(\/\/[^:\s/@]+:)[^@\s/]+(@)/g, "$1••••••••$2")
    .trim()
    .slice(0, 300);
}

function isPlaceholderValue(v: string): boolean {
  const t = v.trim();
  if (t.length < 4) return true;
  if (PLACEHOLDER.test(t)) return true;
  if (/^[\s.x*•-]+$/.test(t)) return true;
  if (t.includes("example.com") || t.includes("process.env") || t.startsWith("<")) return true;
  // Ellipsis / template interpolation / masked examples are documentation, not literals.
  if (t.includes("…") || t.includes("...") || t.includes("${") || t.includes("••")) return true;
  // Scanner probe payloads (wrong passwords sent BY auditors) are not real credentials.
  if (/(wrong|invalid|probe|attacker|not-?a-?real|dummy)/i.test(t)) return true;
  return false;
}

function snippetAround(lines: string[], idx: number, radius = 1): string {
  const from = Math.max(0, idx - radius);
  const to = Math.min(lines.length - 1, idx + radius);
  return lines.slice(from, to + 1).map((l) => redact(l)).join("\n");
}

/** Compare "1.2.3" style versions (missing parts = 0). a < b → -1. */
function cmpVer(a: string, b: string): number {
  const pa = a.split(".").map((n) => parseInt(n, 10) || 0);
  const pb = b.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

const KNOWN_VULN_DEPS: Array<{ name: string; fixedIn: string; note: string }> = [
  { name: "lodash", fixedIn: "4.17.21", note: "prototype pollution (CVE-2019-10744)" },
  { name: "minimist", fixedIn: "1.2.6", note: "prototype pollution (CVE-2021-44906)" },
  { name: "jsonwebtoken", fixedIn: "9.0.0", note: "signature-verification bypass (CVE-2022-23529)" },
  { name: "express", fixedIn: "4.19.2", note: "open-redirect / response handling issues fixed in 4.19.2 (CVE-2024-29041)" },
  { name: "axios", fixedIn: "0.21.2", note: "SSRF via full-path redirects (CVE-2021-3749)" },
  { name: "ws", fixedIn: "7.4.6", note: "DoS via crafted frames (CVE-2021-3423) — 7.x line" },
  { name: "node-fetch", fixedIn: "2.6.7", note: "URL parsing exposure (CVE-2022-0235) — 2.x line" },
  { name: "tar", fixedIn: "6.1.9", note: "arbitrary file overwrite (CVE-2021-37701)" },
  { name: "semver", fixedIn: "7.5.2", note: "ReDoS (CVE-2022-25883)" },
  { name: "json5", fixedIn: "2.2.2", note: "prototype pollution (CVE-2022-46175)" },
  { name: "qs", fixedIn: "6.5.3", note: "prototype manipulation via parse values (CVE-2022-24999)" },
  { name: "word-wrap", fixedIn: "1.2.4", note: "ReDoS (CVE-2023-26115)" },
];

const REAL_SECRET_RULES: Array<{ re: RegExp; title: string; sev: Severity; hint: string }> = [
  { re: /\bAKIA[0-9A-Z]{16}\b/, title: "AWS access key ID committed to source", sev: "CRITICAL", hint: "Revoke the key in IAM immediately, remove it from git history, and load credentials from environment/secret manager only." },
  { re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/, title: "GitHub token committed to source", sev: "CRITICAL", hint: "Revoke the token at github.com/settings/tokens, purge it from git history, and inject tokens via env/CI secrets." },
  { re: /\bsk-[A-Za-z0-9_-]{20,}\b/, title: "API key (sk-…) committed to source", sev: "CRITICAL", hint: "Rotate the key at the provider, remove it from the repo/history, and read it from an environment variable." },
  { re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----/, title: "Private key committed to source", sev: "CRITICAL", hint: "Treat the key as compromised: generate a new one, revoke the old, purge from history, store via secret manager." },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, title: "Slack token committed to source", sev: "CRITICAL", hint: "Revoke/rotate the Slack token and purge it from git history." },
  { re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@'"]+:[^@\s/'"]+@/i, title: "Database connection string with password in source", sev: "CRITICAL", hint: "Move the DSN to an env var / secret manager, rotate the DB password, and purge the string from git history." },
];

// No leading \b: must also catch camelCase/Snake_case names like dbPassword / DB_PASSWORD.
const GENERIC_SECRET_RE = /(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*(["'])([^"'\n]{8,})\2/i;
const FALLBACK_SECRET_RE = /process\.env\.([A-Z0-9_]*(?:SECRET|KEY|PASSWORD|TOKEN)[A-Z0-9_]*)\s*\|\|\s*(["'])([^"'\n]{4,})\2/;
const WEAK_SECRETS = new Set(["secret", "secret123", "123456", "password", "admin", "dev-secret", "development", "your-secret", "mysecret", "jwt-secret", "supersecret", "key", "token"]);

const ROUTE_RECEIVER = /(app|router|server|api|routes?|fastify|koa|hono|express)/i;
const ROUTE_EXCLUDE = new Set(["driver", "db", "pool", "client", "conn", "connection", "redis", "cache", "stmt", "statement", "map", "headers", "params", "query", "searchparams", "collection", "document", "window", "process", "fs", "res", "response", "req", "request", "cookie", "cookies", "session", "storage"]);

export function analyzeRepoFiles(
  inputFiles: RepoFile[],
  opts: { envFiles?: string[]; lockfilesPresent?: boolean } = {},
): RepoAnalysis {
  const files = inputFiles.filter((f) => !SKIP_DIR.test(f.path) && !/(package-lock|yarn\.lock|pnpm-lock|composer\.lock|poetry\.lock)/.test(f.path));
  const codeFiles = files.filter((f) => CODE_EXT.test(f.path) || /(^|\/)(Dockerfile|requirements[^/]*\.txt|package\.json)$/.test(f.path) || /\.ya?ml$/i.test(f.path));
  const findings: RawFinding[] = [];
  const seen = new Set<string>();
  let linesScanned = 0;
  const applicableChecks = new Set<string>();
  let addConfidence: Confidence = "potential";

  const add = (f: Omit<RawFinding, "ref" | "type" | "confidence"> & { type?: RawFinding["type"]; confidence?: Confidence }) => {
    const key = `${f.title}|${f.endpoint}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ ...f, ref: `repo-${findings.length}`, type: f.type ?? "static-code", confidence: f.confidence ?? addConfidence });
  };
  const groupsHit = new Set<string>();

  // Code-only view of every file (literals/comments/regexes masked, positions preserved).
  const maskedFiles = codeFiles.map((f) => ({ ...f, masked: stripNonCode(f.content) }));
  const combined = maskedFiles.map((f) => f.masked).join("\n");
  const rawCombined = codeFiles.map((f) => f.content).join("\n");
  const hasHelmet = /helmet\s*\(/.test(combined) || /setHeader\s*\(\s*['"](?:Content-Security-Policy|X-Frame-Options)['"]/i.test(rawCombined);
  const hasRateLimit = /rateLimit|rate-limit|express-rate-limit|slowDown|throttl|@limiter|Limiter\(|status\(429\)|429\b/.test(combined);
  const hasGlobalAuth = /app\.use\([^;\n]{0,120}(requireAuth|authenticate|isAuthenticated|protectRoutes|authMiddleware|requireLogin)/.test(combined);
  const sanitizerRe = /DOMPurify|sanitize-html|sanitizeHtml|dompurify|bleach|markupsafe|escapeHtml|htmlEscape/;
  const hasDbAccess = /\.query\(|prisma|sequelize|knex|pool\.query|cursor\.execute/i.test(combined);

  const expressEntryRef: { current: { file: string; line: number } | null } = { current: null };
  const routeInfos: RouteInfo[] = [];
  let packageJson: { path: string; content: string } | null = null;
  let depCount = 0;

  for (const file of maskedFiles) {
    const lines = file.content.split(/\r?\n/);
    const maskedLines = file.masked.split(/\r?\n/);
    const lineOffsets: number[] = [];
    let searchFrom = 0;
    for (const l of lines) {
      const idx = file.content.indexOf(l, searchFrom);
      lineOffsets.push(idx < 0 ? searchFrom : idx);
      searchFrom = (idx < 0 ? searchFrom : idx) + l.length + 1;
    }
    const isTest = /(^|\/)(test|tests|__tests__|spec|specs|e2e|demo|fixtures|mocks?)(\/|$)|[._-](test|spec)\.[a-z]+$/i.test(file.path);
    addConfidence = DEMO_DIR.test(file.path) ? "demo" : "potential";
    const isPkg = /(^|\/)package\.json$/.test(file.path);
    if (isPkg) packageJson = file;
    const fileSanitized = sanitizerRe.test(file.masked);
    const fileMasked = file.masked;
    const fileHasShell = /\b(exec|execSync|execFile|spawn|spawnSync)\s*\(/.test(fileMasked)
      || /os\.system\s*\(|subprocess\.|ProcessBuilder|Runtime\.getRuntime/.test(fileMasked)
      || /['"](?:node:)?child_process['"]/.test(file.content);
    lines.forEach((raw, i) => {
      linesScanned++;
      const lineNo = i + 1;
      const ep = `${file.path}:${lineNo}`;
      const line = raw;
      const code = maskedLines[i] ?? "";
      const lineOffset = lineOffsets[i];
      const nearCode = maskedLines.slice(Math.max(0, i - 2), Math.min(maskedLines.length, i + 3)).join("\n");
      // A match is real code only if its starting character was not masked
      // (i.e. it is not inside a string / template / regex / comment).
      const codeAt = (idx: number) => idx >= 0 && idx < line.length && line[idx] === code[idx];

      // --- route extraction (Express/Fastify style + Flask/FastAPI decorators) ---
      const routeRe = /\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|options|head)\s*\(\s*(['"`])(\/[^'"`\n]*?)\3/g;
      let rm: RegExpExecArray | null;
      while ((rm = routeRe.exec(line)) !== null) {
        const receiver = rm[1];
        const routePath = rm[4];
        if (!codeAt(rm.index)) continue;
        if (!ROUTE_RECEIVER.test(receiver) || ROUTE_EXCLUDE.has(receiver.toLowerCase())) continue;
        if (routePath.includes("${") || /\s/.test(routePath) || routePath.length > 200) continue;
        const tail = file.content.slice(lineOffset + rm.index + rm[0].length, lineOffset + rm.index + rm[0].length + 240);
        const segment = tail.split("=>")[0] ?? "";
        const words = (segment.match(/[A-Za-z_$][\w$]*/g) ?? [])
          .filter((w) => !["async", "function", "await", "req", "res", "next", "request", "reply", "json", "status", "send"].includes(w));
        routeInfos.push({ method: rm[2].toUpperCase(), path: routePath, middlewares: [...new Set(words)].slice(0, 8), file: file.path, line: lineNo });
      }
      const pyRoute = line.match(/@([A-Za-z_$][\w$.]*)\.(get|post|put|patch|delete|route)\s*\(\s*['"](\/[^'"]+)['"]/);
      if (pyRoute && codeAt(pyRoute.index ?? 0) && /\b(app|router|api|bp|blueprint)\b/i.test(pyRoute[1])) {
        routeInfos.push({ method: pyRoute[2].toUpperCase() === "ROUTE" ? "GET" : pyRoute[2].toUpperCase(), path: pyRoute[3], middlewares: [], file: file.path, line: lineNo });
      }
      if (!expressEntryRef.current && /\bexpress\s*\(/.test(code)) expressEntryRef.current = { file: file.path, line: lineNo };

      // --- hardcoded secrets: real formats (flagged even in tests) ---
      // Secret rules intentionally inspect raw literals (the secret IS the value).
      for (const rule of REAL_SECRET_RULES) {
        if (rule.re.test(line)) {
          groupsHit.add("secret");
          add({ severity: rule.sev, cwe: "CWE-798", title: rule.title, method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `A value matching a real ${rule.title.toLowerCase()} pattern is present in committed source at ${ep}. Anyone with repo access (or anyone if the repo is public) can use it until it is rotated.` }, middlewares: [], patchHint: rule.hint });
        }
      }
      // --- JWT-specific literal secret ---
      const jwtLit = line.match(/jwt\.(sign|verify)\b[^;]*,\s*(["'])([^"'\n]{2,})\2/);
      if (jwtLit && codeAt(jwtLit.index ?? 0)) {
        const v = jwtLit[3];
        groupsHit.add("secret"); groupsHit.add("jwt");
        const weak = WEAK_SECRETS.has(v.toLowerCase()) || v.length < 16;
        add({ severity: weak ? "CRITICAL" : "HIGH", cwe: "CWE-798", title: weak ? "Weak/hardcoded JWT signing secret in code" : "JWT secret hardcoded in source", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `jwt.${jwtLit[1]} is called with a string-literal secret${weak ? " that is short/guessable" : ""} at ${ep}. Anyone who can guess or read this secret can forge tokens for any user.` }, middlewares: [], patchHint: "const SECRET = process.env.JWT_SECRET; if (!SECRET || SECRET.length < 32) throw new Error('JWT_SECRET missing or too weak'); jwt.sign(payload, SECRET, { expiresIn: '15m', algorithm: 'HS256' });" });
      } else if (!isTest && !isPkg) {
        // --- generic hardcoded credential assignment ---
        const g = line.match(GENERIC_SECRET_RE);
        if (g && codeAt(g.index ?? 0) && !isPlaceholderValue(g[3]) && !/jwt\.(sign|verify)/.test(line)) {
          groupsHit.add("secret");
          add({ severity: "HIGH", cwe: "CWE-798", title: `Hardcoded ${g[1].toLowerCase().replace(/[_-]/g, " ")} in source code`, method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `A credential-looking value is assigned as a string literal at ${ep} and committed to git — it stays in history even after deletion.` }, middlewares: [], patchHint: "Read secrets from the environment / secret manager (never literals): const SECRET = process.env." + g[1].toUpperCase().replace(/[^A-Z0-9]/g, "_") + "; and rotate the committed value." });
        }
        const fb = line.match(FALLBACK_SECRET_RE);
        if (fb && codeAt(fb.index ?? 0) && !isPlaceholderValue(fb[3])) {
          groupsHit.add("secret");
          add({ severity: "HIGH", cwe: "CWE-798", title: `Insecure fallback secret for ${fb[1]}`, method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} falls back to a hardcoded literal when the ${fb[1]} env var is unset — deployments without the var silently run with a public known secret.` }, middlewares: [], patchHint: `const SECRET = process.env.${fb[1]};\nif (!SECRET) throw new Error('${fb[1]} is required'); // fail closed, never fall back to a literal` });
        }
      }
      // Only VERIFICATION contexts count: constructing an alg=none token (e.g. a
      // security scanner's forgery probe) is not the same as accepting one.
      const algNone = /algorithms?\s*:\s*\[[^\]]*['"]none['"]|algorithm\s*:\s*['"]none['"]|\.verify\s*\([^;\n]*['"]none['"]/i.exec(line);
      if (algNone && codeAt(algNone.index)) {
        groupsHit.add("jwt");
        add({ severity: "CRITICAL", cwe: "CWE-347", title: "JWT accepted with alg=none (no signature)", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} configures JWT handling to accept unsigned tokens (alg=none) — anyone can forge any identity.` }, middlewares: [], patchHint: "jwt.verify(token, SECRET, { algorithms: ['HS256'] }); // never allow 'none'" });
      }

      // --- SQL injection (string-built queries only; parameterized forms pass) ---
      const sqlLine = /\b(SELECT\b[^'"`]*\bFROM\b|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)/i.test(line);
      const codeHasSqlCall = /\.(query|execute|raw)\s*\(|\bqueryRawUnsafe\s*\(/.test(code);
      const sqlBuilt = codeHasSqlCall && (
        /\bqueryRawUnsafe\s*\(/.test(code) ||
        (/\.(query|execute|raw)\s*\(\s*`[^`]*\$\{/.test(line) && sqlLine) ||
        (/\.(query|execute)\s*\(\s*['"][^'"]*['"]\s*\+/.test(line) && sqlLine) ||
        (/['"`][^'"`\n]{0,300}(SELECT|INSERT INTO|UPDATE\s+\w+\s+SET|DELETE FROM)[^'"`\n]{0,300}['"`]\s*\+/.test(line) && /\+/.test(line.slice(line.search(/SELECT|INSERT|UPDATE|DELETE/i)))) ||
        (/\.execute\s*\(\s*f['"]/i.test(line) && sqlLine) ||
        (/\.execute\s*\(\s*['"][^'"]*['"]\s*%/.test(line) && sqlLine)
      );
      if (sqlBuilt) {
        groupsHit.add("sqli");
        add({ severity: "HIGH", cwe: "CWE-89", title: "SQL query built by string concatenation/interpolation", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `At ${ep} a SQL statement is assembled with «${"${"}"}» interpolation or + concatenation instead of bound parameters. If any interpolated value comes from the request, this is classic SQL injection.` }, middlewares: [], patchHint: "Use bound parameters, e.g. db.query('SELECT id, name FROM items WHERE id = ?', [id]) — never interpolate input into SQL text." });
      }

      // --- XSS sinks ---
      if (!fileSanitized) {
        const xssHit =
          /\bdangerouslySetInnerHTML\b/.test(code) ||
          /\.innerHTML\s*=\s*[^;\n]*(\+|req\.|query|params|body|data|input|user|location|document)/.test(code) ||
          /document\.write\s*\(\s*(?!['"`])/.test(code) ||
          /\{\{[^}\n]*\|\s*safe\b/.test(line);
        if (xssHit) {
          groupsHit.add("xss");
          add({ severity: "HIGH", cwe: "CWE-79", title: "Unsafe HTML injection sink (possible XSS)", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} writes a non-literal value into HTML (dangerouslySetInnerHTML / innerHTML / document.write / |safe). If that value can contain user input, browsers will execute attacker script in your origin.` }, middlewares: [], patchHint: "Render user input as text (framework auto-escaping) or sanitize with DOMPurify: el.innerHTML = DOMPurify.sanitize(value); never inject raw input as HTML." });
        }
      }

      // --- eval / code generation ---
      if (/\beval\s*\(\s*(?!['"`])/.test(code) || /\bnew\s+Function\s*\(/.test(code)) {
        groupsHit.add("eval");
        add({ severity: "HIGH", cwe: "CWE-95", title: "Dynamic code execution (eval / Function constructor)", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} evaluates dynamically built code. If any part is influenced by input, this is remote code execution.` }, middlewares: [], patchHint: "Remove eval/Function entirely; use a lookup table / parser for the data you were evaluating." });
      }

      // --- command injection ---
      // Require a real shell-API context in this code file (child_process/os.system/…)
      // so DB drivers' exec(`ALTER … ${col}`) style calls never match, plus an
      // input-looking interpolated variable (req/input/user/…), not any ${var}.
      const inputInterp = /\$\{\s*(req|request|input|user|query|body|params|args|name|file|filename|cmd|command|host|url|path|dir|directory|target)\b/i.test(line);
      const execTpl = /\b(exec|execSync|os\.system)\s*\(\s*`[^`]*\$\{/.exec(line);
      const execConcat = /\b(exec|execSync)\s*\([^;\n]*(\+\s*(req\.|request\.)|req\.(body|query|params))/.exec(line);
      if (fileHasShell && ((execTpl && codeAt(execTpl.index) && inputInterp) || (execConcat && codeAt(execConcat.index)) || (/shell\s*:\s*true/.test(code) && inputInterp))) {
        groupsHit.add("cmd");
        add({ severity: "HIGH", cwe: "CWE-78", title: "OS command built from interpolated input", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} passes a template/concatenated string to a shell command — shell metacharacters in input break out into arbitrary command execution.` }, middlewares: [], patchHint: "Use execFile(argvArray) with no shell, validate each argument against an allowlist: execFile('convert', [src, dest]);" });
      }

      // --- SSRF / open redirect / path traversal sinks ---
      const ssrfM = /(\bfetch|axios(\.(get|post|put|request))?|got)\s*\([^;\n]*(req\.(query|params|body)|request\.(query|params|body|args|values))/.exec(line);
      if (ssrfM && codeAt(ssrfM.index)) {
        groupsHit.add("ssrf");
        add({ severity: "HIGH", cwe: "CWE-918", title: "Server fetches a user-controlled URL (SSRF sink)", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} passes request input directly as the fetch/axios URL. An attacker can make your server request cloud metadata (169.254.169.254) or internal services.` }, middlewares: [], patchHint: "Parse with new URL(), allowlist hosts, resolve DNS and reject private/reserved IPs, and fetch with redirect:'error'." });
      }
      const redirectM = /\.redirect\s*\([^;\n]*(req\.(query|params|body)|request\.)/.exec(line);
      if (redirectM && codeAt(redirectM.index)) {
        groupsHit.add("redirect");
        add({ severity: "MEDIUM", cwe: "CWE-601", title: "Open redirect from user-controlled URL", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} redirects to a URL taken from the request — a trusted-domain phishing bounce.` }, middlewares: [], patchHint: "Redirect only to relative paths or allowlisted absolute URLs: const next = ALLOWED_HOSTS.has(u.hostname) ? u : '/';" });
      }
      const pathM = /(sendFile|download|readFile|createReadStream)\s*\([^;\n]*(req\.(query|params|body)|request\.)/.exec(line);
      if (pathM && codeAt(pathM.index)) {
        groupsHit.add("path");
        add({ severity: "MEDIUM", cwe: "CWE-22", title: "Filesystem path taken from request input", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} opens a filesystem path derived from request input — ../ traversal can read files outside the intended directory.` }, middlewares: [], patchHint: "Resolve inside a fixed base dir and verify containment: const p = path.resolve(BASE, name); if (!p.startsWith(BASE)) return res.status(400).end();" });
      }

      // --- error stack leakage ---
      const stackM = /(json|send)\s*\(\s*\{[^;\n]*\b(err|error)\.stack\b|res\.(json|send)\([^;\n]*\.stack\b|stack\s*:\s*(err|error)\b/.exec(line);
      if (stackM && codeAt(stackM.index)) {
        groupsHit.add("errorleak");
        add({ severity: "MEDIUM", cwe: "CWE-209", title: "Stack trace sent to clients in error responses", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} returns err.stack to the client — file paths, versions and internals are disclosed to attackers.` }, middlewares: [], patchHint: "Log the full error server-side and return a generic body: res.status(500).json({ error: 'Internal server error' });" });
      }

      // --- TLS verification disabled (code-only: strings/comments are not config) ---
      if (/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|verify\s*=\s*False/.test(code)) {
        groupsHit.add("tls");
        add({ severity: "MEDIUM", cwe: "CWE-295", title: "TLS certificate verification disabled", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} disables TLS certificate verification — MITM interception of upstream calls becomes trivial.` }, middlewares: [], patchHint: "Remove rejectUnauthorized:false / NODE_TLS_REJECT_UNAUTHORIZED=0; fix the cert chain instead (proper CA bundle)." });
      }

      // --- prototype-pollution sink ---
      const protoM = /(Object\.assign|_\.(merge|defaultsDeep|set)|deepmerge|merge)\s*\([^;\n]*\breq\.(body|query|params)/.exec(line);
      if (protoM && codeAt(protoM.index)) {
        groupsHit.add("proto");
        add({ severity: "MEDIUM", cwe: "CWE-1321", title: "Unsanitized request object merged into server objects (prototype pollution sink)", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} merges req.body/query/params directly into an object — keys like __proto__ can pollute Object.prototype server-wide.` }, middlewares: [], patchHint: "Validate with a schema (zod/joi) and pick fields explicitly; sanitize __proto__/constructor/prototype keys before merging." });
      }

      // --- weak randomness for security values (code-only) ---
      if (/Math\.random\s*\(/.test(code) && /\b(token|otp|session|secret|reset|nonce|code|password)\b/i.test(nearCode)) {
        groupsHit.add("random");
        add({ severity: "MEDIUM", cwe: "CWE-338", title: "Math.random() used for a security token", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} generates a token/OTP/session value with Math.random(), whose output is predictable from observed values.` }, middlewares: [], patchHint: "Use crypto.randomBytes(32).toString('hex') or crypto.randomInt() for tokens, OTPs and session ids." });
      }

      // --- weak hash near passwords ---
      const hashM = /(createHash\(\s*['"](md5|sha1)['"]|hashlib\.(md5|sha1)\s*\()/i.exec(line);
      if (hashM && codeAt(hashM.index) && /password|passwd|pwd/i.test(nearCode)) {
        groupsHit.add("weakhash");
        add({ severity: "MEDIUM", cwe: "CWE-916", title: "Fast/weak hash (MD5/SHA-1) used around passwords", method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} hashes password material with MD5/SHA-1 — fast unsalted hashes fall to GPU cracking instantly if the DB leaks.` }, middlewares: [], patchHint: "Hash passwords with bcrypt(cost>=12) or argon2id; never MD5/SHA-1." });
      }

      // --- session cookie without HttpOnly ---
      const cookieM = /res\.cookie\(\s*['"]([^'"]+)['"]/.exec(line);
      if (cookieM && codeAt(cookieM.index) && /sess|token|auth|jwt|sid|access/i.test(cookieM[1])) {
        const at = lineOffset + (cookieM.index ?? 0);
        const windowText = file.content.slice(at, at + 260);
        if (!/httpOnly\s*:\s*true/.test(windowText)) {
          groupsHit.add("cookie");
          add({ severity: "MEDIUM", cwe: "CWE-1004", title: `Session cookie "${cookieM[1]}" set without HttpOnly`, method: "STATIC", endpoint: ep, evidence: { payload: ep, statusCodes: [], responseSnippet: snippetAround(lines, i), detail: `${ep} sets the ${cookieM[1]} cookie without httpOnly:true in the same call — any XSS can then read and steal the session.` }, middlewares: [], patchHint: "res.cookie('session', id, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });" });
        }
      }
    });

    // --- CORS wildcard + credentials (per-file options block) ---
    const corsRe = /\bcors\s*\(\s*\{([\s\S]{0,400}?)\}\s*\)/g;
    let cm: RegExpExecArray | null;
    while ((cm = corsRe.exec(file.content)) !== null) {
      // Must start in real code, not in an example string/comment.
      if (file.masked[cm.index] !== file.content[cm.index]) continue;
      const optsText = cm[1];
      const wildcard = /origin\s*:\s*(['"]\*['"]|true\b|\(?\s*req\s*\)\s*=>\s*true)/.test(optsText) || /origin\s*:\s*['"]\*['"]/.test(optsText);
      const creds = /credentials\s*:\s*true/.test(optsText);
      if (wildcard && creds) {
        const lineNo = file.content.slice(0, cm.index).split("\n").length;
        groupsHit.add("cors");
        add({ severity: "HIGH", cwe: "CWE-942", title: "CORS allows any origin WITH credentials", method: "STATIC", endpoint: `${file.path}:${lineNo}`, evidence: { payload: `${file.path}:${lineNo}`, statusCodes: [], responseSnippet: redact(cm[0].slice(0, 300)), detail: `At ${file.path}:${lineNo} CORS reflects/allows every origin together with credentials:true — any website can make credentialed requests as a logged-in user.` }, middlewares: [], patchHint: "Allowlist exact origins and only then enable credentials:\nconst ALLOWED = ['https://app.example.com'];\norigin: (o, cb) => !o || ALLOWED.includes(o) ? cb(null, true) : cb(new Error('CORS'))" });
        break;
      }
    }
  }

  if (codeFiles.length > 0) {
    for (const g of ["secret", "jwt", "sqli", "xss", "eval", "cmd", "ssrf", "redirect", "path", "errorleak", "tls", "proto", "random", "weakhash", "cookie", "cors"]) applicableChecks.add(g);
  }
  addConfidence = "potential";

  // --- repo-level: committed .env files ---
  applicableChecks.add("env");
  for (const envPath of opts.envFiles ?? []) {
    groupsHit.add("secret");
    add({ severity: "HIGH", cwe: "CWE-538", type: "discovery", title: "Real .env file committed to the repository", method: "STATIC", endpoint: envPath, evidence: { payload: envPath, statusCodes: [], responseSnippet: envPath, detail: `${envPath} exists in the repo tree (not just .env.example). Env files usually hold DB passwords and API secrets — assume everything in it is public if the repo is public, and rotate those secrets.` }, middlewares: [] });
  }

  // --- repo-level: unprotected admin routes (no auth middleware anywhere) ---
  const routes: DiscoveredRoute[] = [];
  const routeSeen = new Set<string>();
  for (const r of routeInfos) {
    const k = `${r.method} ${r.path}`;
    if (routeSeen.has(k)) continue;
    routeSeen.add(k);
    routes.push({ method: r.method, path: r.path, middlewares: r.middlewares });
  }
  if (routes.length > 0) applicableChecks.add("routes");
  const adminRoutes = routeInfos.filter((r) => /(^|\/)admin(\/|$)/i.test(r.path) || /^\/api\/admin/i.test(r.path));
  const authish = (ws: string[]) => ws.some((w) => /auth|protect|require|session|token|guard|acl|role|admin|user|verify|logged/i.test(w));
  if (adminRoutes.length > 0) applicableChecks.add("adminauth");
  for (const r of adminRoutes) {
    if (!authish(r.middlewares) && !hasGlobalAuth) {
      groupsHit.add("adminauth");
      add({ severity: "MEDIUM", cwe: "CWE-862", confidence: DEMO_DIR.test(r.file) ? "demo" : "potential", title: `Admin route ${r.method} ${r.path} has no auth middleware in source`, method: "STATIC", endpoint: `${r.file}:${r.line}`, evidence: { payload: `${r.method} ${r.path}`, statusCodes: [], responseSnippet: `${r.method} ${r.path} registered without auth middleware at ${r.file}:${r.line}`, detail: `Route ${r.method} ${r.path} is registered at ${r.file}:${r.line} with no auth/role middleware argument, and no global auth middleware was found in the scanned source. If nothing upstream (proxy/gateway) protects it, anyone can call it. Verify manually.` }, middlewares: r.middlewares, patchHint: `app.${r.method.toLowerCase()}('${r.path}', requireAuth, requireRole('admin'), handler);` });
    }
  }

  // --- repo-level: login route without any rate limiting in the codebase ---
  const loginRoute = routeInfos.find((r) => /(login|sign-?in|auth\/login|oauth\/token|forgot|reset-password)/i.test(r.path));
  if (loginRoute) applicableChecks.add("ratelimit");
  if (loginRoute && !hasRateLimit) {
    groupsHit.add("ratelimit");
    add({ severity: "MEDIUM", cwe: "CWE-307", confidence: DEMO_DIR.test(loginRoute.file) ? "demo" : "potential", title: `Auth route ${loginRoute.method} ${loginRoute.path} — no rate limiting found in source`, method: "STATIC", endpoint: `${loginRoute.file}:${loginRoute.line}`, evidence: { payload: `${loginRoute.method} ${loginRoute.path}`, statusCodes: [], responseSnippet: `${loginRoute.method} ${loginRoute.path} at ${loginRoute.file}:${loginRoute.line}`, detail: `An authentication route exists (${loginRoute.path}) but no rate-limit/throttle/429 handling was found anywhere in the scanned source. If the platform (proxy/WAF) does not throttle it, passwords can be guessed at full speed.` }, middlewares: loginRoute.middlewares, patchHint: "import rateLimit from 'express-rate-limit';\nconst authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 5, standardHeaders: 'draft-8', legacyHeaders: false });\napp.post('" + loginRoute.path + "', authLimiter, handler);" });
  }

  // --- repo-level: Express app without security headers in source ---
  const entry = expressEntryRef.current;
  if (entry) applicableChecks.add("headers");
  if (entry && !hasHelmet) {
    groupsHit.add("headers");
    add({ severity: "LOW", cwe: "CWE-693", confidence: DEMO_DIR.test(entry.file) ? "demo" : "potential", title: "No security-headers setup found in Express source", method: "STATIC", endpoint: `${entry.file}:${entry.line}`, evidence: { payload: `${entry.file}:${entry.line}`, statusCodes: [], responseSnippet: snippetAround(codeFiles.find((f) => f.path === entry.file)?.content.split(/\r?\n/) ?? [], entry.line - 1), detail: `An Express app is created at ${entry.file}:${entry.line} but no helmet/CSP/X-Frame-Options setup was found in the scanned source. Headers may be added by a proxy — verify live responses.` }, middlewares: [], patchHint: "import helmet from 'helmet';\napp.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\"], frameAncestors: [\"'none'\"] } }, frameguard: { action: 'deny' } }));" });
  }

  // --- dependencies: known-vulnerable versions + lockfile ---
  if (packageJson) {
    applicableChecks.add("deps");
    applicableChecks.add("lockfile");
    try {
      const pkg = JSON.parse(packageJson.content) as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      depCount = Object.keys(deps).length;
      for (const [name, range] of Object.entries(deps)) {
        const known = KNOWN_VULN_DEPS.find((d) => d.name === name);
        if (!known) continue;
        const ver = (String(range).match(/(\d+\.\d+\.\d+)/) ?? [])[1];
        if (ver && cmpVer(ver, known.fixedIn) < 0) {
          groupsHit.add("deps");
          add({ severity: "HIGH", cwe: "CWE-1104", title: `Vulnerable dependency: ${name}@${ver}`, method: "STATIC", endpoint: "package.json", evidence: { payload: `package.json → ${name}@${ver}`, statusCodes: [], responseSnippet: `"${name}": "${range}"`, detail: `${name}@${ver} is below the fixed version ${known.fixedIn} (${known.note}). Upgrade: npm i ${name}@^${known.fixedIn} and re-test.` }, middlewares: [], patchHint: `npm install ${name}@^${known.fixedIn}   # fixes: ${known.note}` });
        }
      }
    } catch { /* malformed package.json — ignore */ }
    if (opts.lockfilesPresent === false) {
      groupsHit.add("lockfile");
      add({ severity: "LOW", cwe: "CWE-494", title: "No dependency lockfile committed (package-lock.json / yarn.lock / pnpm-lock.yaml)", method: "STATIC", endpoint: "package.json", evidence: { payload: "package.json", statusCodes: [], responseSnippet: "package.json present, no lockfile in repo tree", detail: "Without a lockfile, installs resolve to whatever versions are latest that day — builds are not reproducible and a compromised upstream release can slip in silently." }, middlewares: [], patchHint: "npm install  # generates package-lock.json — commit it; deploy with npm ci" });
    }
  }

  // --- passed checks (only where the category was actually applicable) ---
  const passedChecks: string[] = [];
  if (applicableChecks.has("secret") && codeFiles.length > 0 && !groupsHit.has("secret")) passedChecks.push(`No hardcoded secrets or credential strings found in ${codeFiles.length} scanned file(s)`);
  if (applicableChecks.has("env") && (opts.envFiles ?? []).length === 0) passedChecks.push("No committed real .env file in the repo tree");
  if (hasDbAccess && !groupsHit.has("sqli")) passedChecks.push("Database access uses bound parameters (no string-built SQL found)");
  if (applicableChecks.has("xss") && !groupsHit.has("xss")) passedChecks.push("No unsafe HTML-injection sinks (innerHTML/dangerouslySetInnerHTML/document.write) found in code");
  if (applicableChecks.has("eval") && !groupsHit.has("eval")) passedChecks.push("No eval/new Function dynamic code execution in code");
  if (applicableChecks.has("cmd") && !groupsHit.has("cmd")) passedChecks.push("No OS command built from request input in code");
  if (applicableChecks.has("ssrf") && !groupsHit.has("ssrf")) passedChecks.push("No direct request-controlled server-side fetch (SSRF sink) in code");
  if (applicableChecks.has("redirect") && !groupsHit.has("redirect")) passedChecks.push("No request-controlled redirect (open redirect) in code");
  if (applicableChecks.has("path") && !groupsHit.has("path")) passedChecks.push("No request-controlled filesystem path in code");
  if (applicableChecks.has("errorleak") && !groupsHit.has("errorleak")) passedChecks.push("No stack traces sent to clients in code");
  if (applicableChecks.has("tls") && !groupsHit.has("tls")) passedChecks.push("TLS certificate verification not disabled in code");
  if (applicableChecks.has("proto") && !groupsHit.has("proto")) passedChecks.push("No unsanitized request-body merge (prototype pollution sink) in code");
  if (applicableChecks.has("random") && !groupsHit.has("random")) passedChecks.push("No Math.random() used for security tokens in code");
  if (applicableChecks.has("weakhash") && !groupsHit.has("weakhash")) passedChecks.push("No MD5/SHA-1 password hashing in code");
  if (applicableChecks.has("cookie") && !groupsHit.has("cookie")) passedChecks.push("No session cookie set without HttpOnly in code");
  if (routes.length > 0) passedChecks.push(`${routes.length} route(s) mapped from source code`);
  if (adminRoutes.length > 0 && !groupsHit.has("adminauth")) passedChecks.push("Admin routes carry auth/role middleware in source");
  if (loginRoute && hasRateLimit) passedChecks.push("Rate-limiting present for auth routes in source");
  if (entry && hasHelmet) passedChecks.push("Security headers (helmet/CSP) configured in source");
  if (packageJson && !groupsHit.has("deps")) passedChecks.push(`No known-vulnerable dependency versions from the curated list (${depCount} dependencies checked)`);
  if (packageJson && opts.lockfilesPresent !== false) passedChecks.push("Dependency lockfile present in the repo tree");
  if (!groupsHit.has("cors")) passedChecks.push("CORS is not configured as wildcard-with-credentials");
  if (!groupsHit.has("jwt")) passedChecks.push("No alg=none or literal-secret JWT handling found");

  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  findings.forEach((f, i) => { f.ref = `repo-${i}`; });

  return { findings: findings.slice(0, 50), passedChecks, checksRun: applicableChecks.size, routes, filesScanned: codeFiles.length, linesScanned };
}

/* ---------------- GitHub fetching ---------------- */

const SKIP_FETCH_DIR = /(^|\/)(\.git|node_modules|dist|build|vendor|coverage|\.next|out)(\/|$)/;
const FETCH_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|rb|php|java|go|cs|kt|rs|html?|jinja2?|ejs|hbs|mustache|json|ya?ml|toml|lock)$/i;
const MAX_FILES = 250;
const MAX_BYTES = 4_000_000;

async function ghFetch(token: string, path: string, accept = "application/vnd.github+json"): Promise<Response> {
  const headers: Record<string, string> = { accept, "user-agent": "DebugHunter" };
  if (token) headers.authorization = `Bearer ${token}`;
  return fetch(`https://api.github.com${path}`, { headers, signal: AbortSignal.timeout(25000) });
}

/**
 * Full in-dashboard repo audit: fetch meta + file tree, pull source files,
 * run analyzeRepoFiles. Token may be "" for public repos (rate-limited).
 */
export async function scanGitHubRepo(args: {
  token: string;
  fullName: string;
  log: RepoLog;
}): Promise<RepoAnalysis & { homepage: string | null; defaultBranch: string; filesTotal: number; truncated: boolean }> {
  const { token, fullName, log } = args;
  const metaRes = await ghFetch(token, `/repos/${fullName}`);
  const meta = (await metaRes.json().catch(() => ({}))) as { default_branch?: string; homepage?: string | null; message?: string };
  if (!metaRes.ok) throw new Error(`GitHub repo lookup failed (${metaRes.status}): ${meta.message ?? "not found or no access"}`);
  const branch = meta.default_branch || "main";
  const homepage = typeof meta.homepage === "string" && /^https?:\/\//i.test(meta.homepage.trim()) ? meta.homepage.trim() : null;
  log("ok", `repo ${fullName} · branch ${branch}${homepage ? ` · live site ${homepage}` : ""}`);

  const treeRes = await ghFetch(token, `/repos/${fullName}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  const tree = (await treeRes.json().catch(() => ({}))) as { tree?: Array<{ path: string; type: string; size?: number }>; truncated?: boolean; message?: string };
  if (!treeRes.ok || !Array.isArray(tree.tree)) throw new Error(`GitHub tree lookup failed (${treeRes.status}): ${tree.message ?? "unknown error"}`);
  const blobs = tree.tree.filter((t) => t.type === "blob" && !SKIP_FETCH_DIR.test(t.path));
  const envFiles = blobs.map((b) => b.path).filter((p) => /(^|\/)\.env(\..*)?$/.test(p) && !/(example|sample|template)/i.test(p));
  const lockfilesPresent = blobs.some((b) => /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|poetry\.lock|Cargo\.lock)$/.test(b.path));
  const hasPackageJson = blobs.some((b) => /(^|\/)package\.json$/.test(b.path));

  let candidates = blobs.filter((b) => FETCH_EXT.test(b.path) && !/(package-lock|yarn\.lock|pnpm-lock)/.test(b.path));
  // Prioritise real source over config/docs noise when a repo is huge.
  const priority = (p: string) => (/^(src|server|app|api|lib|backend|functions)\//.test(p) ? 0 : CODE_EXT.test(p) ? 1 : /(^|\/)package\.json$/.test(p) ? 0 : 2);
  candidates.sort((a, b) => priority(a.path) - priority(b.path) || (a.path < b.path ? -1 : 1));
  let bytes = 0;
  const chosen: typeof candidates = [];
  for (const c of candidates) {
    if (chosen.length >= MAX_FILES) break;
    if (/(^|\/)\.env(\..*)?$/.test(c.path)) continue; // never fetch real env contents
    const size = c.size ?? 0;
    if (size > 250_000) continue;
    if (bytes + size > MAX_BYTES) break;
    bytes += size;
    chosen.push(c);
  }
  const truncated = Boolean(tree.truncated) || candidates.length > chosen.length;
  log("info", `tree: ${blobs.length} files · fetching ${chosen.length} source file(s)${truncated ? " (cap reached — largest/remaining files skipped)" : ""}…`);

  const files: RepoFile[] = [];
  let cursor = 0;
  const workers = Array.from({ length: 6 }, async () => {
    while (cursor < chosen.length) {
      const idx = cursor++;
      const item = chosen[idx];
      try {
        const r = await ghFetch(token, `/repos/${fullName}/contents/${item.path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(branch)}`, "application/vnd.github.raw+json");
        if (!r.ok) continue;
        const text = await r.text();
        if (text.includes("\u0000")) continue;
        files.push({ path: item.path, content: text.slice(0, 250_000) });
      } catch { /* skip unreadable file */ }
    }
  });
  await Promise.all(workers);
  if (files.length === 0) throw new Error("No source files could be fetched from this repo (empty repo or no access).");
  log("ok", `fetched ${files.length} file(s) · running static analysis…`);

  const analysis = analyzeRepoFiles(files, { envFiles, lockfilesPresent: hasPackageJson ? lockfilesPresent : undefined });
  return { ...analysis, homepage, defaultBranch: branch, filesTotal: blobs.length, truncated };
}
