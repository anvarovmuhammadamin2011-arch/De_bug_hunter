import type { Severity } from "./types.js";

/**
 * The 120-technique attack catalog.
 *
 * mode:
 *  - "active"  — a live, non-destructive HTTP probe can confirm it (evidence-based:
 *                error signature, computed canary, differential response, timing).
 *  - "passive" — confirmed by inspecting responses/config already observed
 *                (headers, cookies, tokens, exposed paths) — no exploit request needed.
 *  - "manual"  — cannot be safely/confirmed automatically without credentials, a
 *                browser, an out-of-band callback server, or a payload that would
 *                damage/DoS the target. These are listed for coverage transparency
 *                and NEVER produce a finding on their own.
 */
export type AttackMode = "active" | "passive" | "manual";

export interface AttackTechnique {
  id: number;
  name: string;
  category: string;
  severity: Severity;
  cwe: string;
  mode: AttackMode;
  /** Why manual techniques are not auto-fired (shown in coverage summaries). */
  note?: string;
}

const INJ = "I. Injection";
const XSS = "II. XSS & Client-Side";
const AUTH = "III. Auth & Session";
const FILE = "IV. Access Control & Files";
const SRV = "V. Server, API & Logic";

const M = "manual";
const A = "active";
const P = "passive";

type Row = [number, string, Severity, string, AttackMode, string, string?];
const ROWS: Row[] = [
  // I. Injection (1-25)
  [1, "In-Band SQL Injection (Error-based)", "HIGH", "CWE-89", A, INJ],
  [2, "In-Band SQL Injection (Union-based)", "HIGH", "CWE-89", A, INJ],
  [3, "Blind SQL Injection (Boolean-based)", "HIGH", "CWE-89", A, INJ],
  [4, "Blind SQL Injection (Time-based)", "HIGH", "CWE-89", A, INJ],
  [5, "Out-of-Band SQL Injection (DNS/HTTP exfiltration)", "CRITICAL", "CWE-89", M, INJ, "needs an OOB callback listener; exfiltration probes are never fired blindly"],
  [6, "Second-Order SQL Injection", "HIGH", "CWE-89", M, INJ, "needs a stored-value flow plus a second request context (credentials/session)"],
  [7, "SQL Injection via HTTP Headers", "HIGH", "CWE-89", A, INJ],
  [8, "SQL Injection via Cookies", "HIGH", "CWE-89", A, INJ],
  [9, "NoSQL Injection ($ne/$gt/$where)", "HIGH", "CWE-943", A, INJ],
  [10, "NoSQL Blind Timing Injection", "HIGH", "CWE-943", M, INJ, "timing-only NoSQLi needs an auth context to distinguish from network jitter"],
  [11, "OS Command Injection (direct, canary echo)", "CRITICAL", "CWE-78", A, INJ],
  [12, "Blind OS Command Injection (time delay)", "CRITICAL", "CWE-78", A, INJ],
  [13, "OS Command Injection via File Names", "CRITICAL", "CWE-78", M, INJ, "requires an upload/rename flow with credentials"],
  [14, "Server-Side Template Injection (Jinja2/Python)", "CRITICAL", "CWE-94", A, INJ],
  [15, "SSTI (Twig/PHP)", "CRITICAL", "CWE-94", A, INJ],
  [16, "SSTI (Freemarker/Velocity/Java)", "CRITICAL", "CWE-94", A, INJ],
  [17, "LDAP Injection (auth bypass)", "HIGH", "CWE-90", A, INJ],
  [18, "Blind LDAP Injection", "HIGH", "CWE-90", M, INJ, "needs an authenticated search context / OOB"],
  [19, "XPath Injection", "HIGH", "CWE-91", A, INJ],
  [20, "XQuery Injection", "HIGH", "CWE-91", M, INJ, "rare backend; no safe generic canary — manual verification"],
  [21, "CRLF Injection (Response Splitting)", "MEDIUM", "CWE-113", A, INJ],
  [22, "Email Header Injection (SMTP)", "HIGH", "CWE-93", M, INJ, "would send real mail through the target; never fired automatically"],
  [23, "Host Header Injection (password-reset poisoning)", "HIGH", "CWE-601", A, INJ],
  [24, "Expression Language (EL) Injection", "CRITICAL", "CWE-94", A, INJ],
  [25, "ORM Injection (Hibernate/Django/Sequelize)", "HIGH", "CWE-89", M, INJ, "framework-specific; needs ORM-aware payloads per stack — manual"],
  // II. XSS & client-side (26-50)
  [26, "Reflected XSS (GET)", "HIGH", "CWE-79", A, XSS],
  [27, "Reflected XSS (POST)", "HIGH", "CWE-79", A, XSS],
  [28, "Stored XSS (comments/profile/chat)", "HIGH", "CWE-79", A, XSS],
  [29, "DOM-based XSS", "HIGH", "CWE-79", M, XSS, "needs a real browser executing the page"],
  [30, "Blind XSS (admin panel/log execution)", "HIGH", "CWE-79", M, XSS, "needs an admin-view/navigation step and OOB callback"],
  [31, "Mutation XSS (mXSS)", "HIGH", "CWE-79", M, XSS, "needs browser HTML-parser differential"],
  [32, "Self-XSS", "LOW", "CWE-79", M, XSS, "by definition requires the victim to paste/execute — social-engineering class"],
  [33, "XSS via File Upload (SVG/HTML/XML)", "HIGH", "CWE-434", M, XSS, "covered partially by the upload suite (#81-84); script execution needs a browser"],
  [34, "XSS via Markdown / Rich Text Editor", "HIGH", "CWE-79", M, XSS, "needs the editor's render pipeline + browser"],
  [35, "XSS via javascript: URI", "HIGH", "CWE-79", A, XSS],
  [36, "XSS via data: URI", "MEDIUM", "CWE-79", A, XSS],
  [37, "PostMessage XSS", "HIGH", "CWE-79", M, XSS, "needs a browser listening for postMessage"],
  [38, "Client-Side Template Injection (Angular/Vue/React)", "HIGH", "CWE-94", M, XSS, "needs a browser rendering the SPA"],
  [39, "DOM Clobbering", "MEDIUM", "CWE-79", M, XSS, "needs a browser DOM"],
  [40, "Client-Side Prototype Pollution", "MEDIUM", "CWE-1321", M, XSS, "needs a browser JS context"],
  [41, "CSRF (GET-based state change)", "MEDIUM", "CWE-352", P, XSS],
  [42, "CSRF (POST form-urlencoded, no token)", "MEDIUM", "CWE-352", A, XSS],
  [43, "CSRF (JSON/text-plain content-type bypass)", "MEDIUM", "CWE-352", A, XSS],
  [44, "CSRF Token Validation Bypass (token removed)", "MEDIUM", "CWE-352", M, XSS, "needs a valid session + a known-good state-changing request to replay"],
  [45, "CSRF via SameSite misconfiguration", "MEDIUM", "CWE-352", P, XSS],
  [46, "Clickjacking (UI redressing)", "MEDIUM", "CWE-1021", P, XSS],
  [47, "Tabnabbing (target=_blank / window.opener)", "LOW", "CWE-1022", M, XSS, "needs rendered-page link inspection in a browser"],
  [48, "CORS arbitrary-origin trust", "MEDIUM", "CWE-942", P, XSS],
  [49, "CORS null-origin bypass", "MEDIUM", "CWE-942", A, XSS],
  [50, "Open Redirect", "MEDIUM", "CWE-601", A, XSS],
  // III. Auth & session (51-70)
  [51, "Credential Stuffing", "HIGH", "CWE-307", P, AUTH],
  [52, "Password Spraying", "HIGH", "CWE-307", P, AUTH],
  [53, "Brute Force Login (no rate-limit)", "CRITICAL", "CWE-307", A, AUTH],
  [54, "Username Enumeration", "MEDIUM", "CWE-204", A, AUTH],
  [55, "Session Fixation", "MEDIUM", "CWE-384", M, AUTH, "needs completing a login with target credentials to prove the id survives"],
  [56, "Session Hijacking surface (unflagged cookies)", "HIGH", "CWE-614", P, AUTH],
  [57, "Session Replay", "HIGH", "CWE-384", M, AUTH, "needs a real authenticated session to replay after logout"],
  [58, "Weak Session ID entropy", "MEDIUM", "CWE-340", P, AUTH],
  [59, "Logout does not invalidate session", "MEDIUM", "CWE-613", M, AUTH, "needs an authenticated session"],
  [60, "JWT alg=none bypass", "CRITICAL", "CWE-347", A, AUTH],
  [61, "JWT weak-secret brute force (HS256)", "HIGH", "CWE-347", P, AUTH],
  [62, "JWT algorithm confusion (RS256->HS256)", "CRITICAL", "CWE-347", M, AUTH, "needs the server's RSA public key to attempt confusion"],
  [63, "JWT jku/x5u header injection surface", "HIGH", "CWE-347", P, AUTH],
  [64, "JWT kid path-traversal/SQLi surface", "MEDIUM", "CWE-347", P, AUTH],
  [65, "2FA response manipulation", "CRITICAL", "CWE-307", A, AUTH],
  [66, "2FA/MFA code brute force", "HIGH", "CWE-307", P, AUTH],
  [67, "2FA direct-endpoint bypass", "CRITICAL", "CWE-287", A, AUTH],
  [68, "OAuth redirect_uri manipulation", "HIGH", "CWE-601", M, AUTH, "needs a real OAuth client registration + provider flow"],
  [69, "OAuth state missing (account-linking CSRF)", "MEDIUM", "CWE-352", P, AUTH],
  [70, "Password-reset token leakage (Referer)", "HIGH", "CWE-359", M, AUTH, "needs a real reset token + navigation chain"],
  // IV. Access control & files (71-90)
  [71, "Horizontal IDOR", "HIGH", "CWE-639", A, FILE],
  [72, "Vertical IDOR (privilege escalation)", "CRITICAL", "CWE-862", A, FILE],
  [73, "IDOR via HTTP method override", "HIGH", "CWE-639", M, FILE, "would issue real DELETE/PUT mutations; never fired blindly"],
  [74, "IDOR via HTTP parameter pollution", "MEDIUM", "CWE-639", M, FILE, "needs two authorized identities to prove cross-account impact"],
  [75, "UUID/GUID predictability", "MEDIUM", "CWE-340", M, FILE, "needs a sample of issued ids per account"],
  [76, "Path Traversal (../)", "HIGH", "CWE-22", A, FILE],
  [77, "Path Traversal encoding bypass", "HIGH", "CWE-22", A, FILE],
  [78, "Local File Inclusion (LFI)", "HIGH", "CWE-98", A, FILE],
  [79, "LFI via PHP wrappers (php://filter)", "HIGH", "CWE-98", A, FILE],
  [80, "Remote File Inclusion (RFI)", "CRITICAL", "CWE-98", A, FILE],
  [81, "Arbitrary file upload (web-shell extensions)", "CRITICAL", "CWE-434", A, FILE],
  [82, "File-upload extension blacklist bypass", "HIGH", "CWE-434", A, FILE],
  [83, "Upload MIME/magic-byte spoofing surface", "HIGH", "CWE-434", A, FILE],
  [84, "File-upload path traversal (../ in filename)", "HIGH", "CWE-434", A, FILE],
  [85, "Zip Slip", "HIGH", "CWE-22", M, FILE, "archive extraction is destructive; manual verification only"],
  [86, "Pixel-flood (decompression bomb)", "MEDIUM", "CWE-400", M, FILE, "DoS-class payload; never fired automatically"],
  [87, "ImageTragick-style parser RCE", "CRITICAL", "CWE-94", M, FILE, "exploit payloads against image parsers are not fired blindly"],
  [88, "Forced browsing (hidden pages)", "MEDIUM", "CWE-425", P, FILE],
  [89, "Exposed sensitive files (.git/.env/backups)", "HIGH", "CWE-200", P, FILE],
  [90, "Directory listing enabled", "MEDIUM", "CWE-548", A, FILE],
  // V. Server, API & logic (91-120)
  [91, "SSRF (basic)", "CRITICAL", "CWE-918", A, SRV],
  [92, "Blind SSRF (out-of-band)", "HIGH", "CWE-918", M, SRV, "needs an OOB callback listener"],
  [93, "SSRF to cloud metadata (169.254.169.254)", "CRITICAL", "CWE-918", A, SRV],
  [94, "SSRF filter bypass (decimal/hex/IPv6 IPs)", "HIGH", "CWE-918", A, SRV],
  [95, "XXE (external entity file disclosure)", "HIGH", "CWE-611", A, SRV],
  [96, "Blind XXE (out-of-band DTD)", "HIGH", "CWE-611", M, SRV, "needs an OOB callback listener"],
  [97, "XXE via file upload (DOCX/XLSX/SVG)", "HIGH", "CWE-611", M, SRV, "needs the target's document-ingestion flow"],
  [98, "Billion Laughs (XML bomb)", "MEDIUM", "CWE-400", M, SRV, "DoS-class payload; never fired automatically"],
  [99, "Insecure deserialization", "CRITICAL", "CWE-502", M, SRV, "gadget payloads are RCE-class; manual verification only"],
  [100, "Server-side prototype pollution", "HIGH", "CWE-1321", M, SRV, "pollutes the target process state; manual verification only"],
  [101, "HTTP request smuggling (CL.TE)", "HIGH", "CWE-444", M, SRV, "poisons shared connection pools; never fired automatically"],
  [102, "HTTP request smuggling (TE.CL)", "HIGH", "CWE-444", M, SRV, "poisons shared connection pools; never fired automatically"],
  [103, "HTTP/2 request smuggling", "HIGH", "CWE-444", M, SRV, "desync-class; manual verification only"],
  [104, "Web cache poisoning (unkeyed headers)", "HIGH", "CWE-525", A, SRV],
  [105, "Web cache deception", "MEDIUM", "CWE-525", M, SRV, "needs an authenticated session + cache rules"],
  [106, "Race condition (limit overrun)", "HIGH", "CWE-366", M, SRV, "parallel mutations on real balances/coupons; manual verification only"],
  [107, "Business logic flaw (negative quantities)", "MEDIUM", "CWE-840", M, SRV, "would create real orders/transactions; manual verification only"],
  [108, "Price manipulation (client-side amount)", "HIGH", "CWE-472", M, SRV, "would create real payments; manual verification only"],
  [109, "Mass assignment (role=admin)", "HIGH", "CWE-915", A, SRV],
  [110, "GraphQL introspection enabled", "MEDIUM", "CWE-200", A, SRV],
  [111, "GraphQL batching attack surface", "MEDIUM", "CWE-770", A, SRV],
  [112, "GraphQL deep-recursion DoS", "MEDIUM", "CWE-400", M, SRV, "availability-class query; manual verification only"],
  [113, "WebSocket hijacking (CSWSH)", "HIGH", "CWE-1385", M, SRV, "needs a browser WebSocket context + session"],
  [114, "WebSocket message manipulation", "HIGH", "CWE-1385", M, SRV, "needs an authenticated WS session"],
  [115, "Subdomain takeover", "HIGH", "CWE-404", M, SRV, "needs the target's DNS zone inventory"],
  [116, "HTTP flood (Layer-7 DoS)", "HIGH", "CWE-400", M, SRV, "DoS-class; explicitly never fired automatically"],
  [117, "Slowloris / Slow-POST DoS", "MEDIUM", "CWE-400", M, SRV, "DoS-class; explicitly never fired automatically"],
  [118, "ReDoS", "MEDIUM", "CWE-1333", M, SRV, "needs the target's regex inventory; timing attacks are DoS-class"],
  [119, "Missing security headers", "MEDIUM", "CWE-693", P, SRV],
  [120, "Verbose errors / stack-trace disclosure", "MEDIUM", "CWE-209", A, SRV],
];

export const ATTACK_CATALOG: AttackTechnique[] = ROWS.map(
  ([id, name, severity, cwe, mode, category, note]) => ({ id, name, severity, cwe, mode, category, ...(note ? { note } : {}) }),
);

export const attackById = new Map(ATTACK_CATALOG.map((a) => [a.id, a]));

export function catalogCoverage(): { total: number; active: number; passive: number; manual: number } {
  return {
    total: ATTACK_CATALOG.length,
    active: ATTACK_CATALOG.filter((a) => a.mode === "active").length,
    passive: ATTACK_CATALOG.filter((a) => a.mode === "passive").length,
    manual: ATTACK_CATALOG.filter((a) => a.mode === "manual").length,
  };
}
