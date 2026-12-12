// PASSIVE header audit — fetch-es only. No POSTs, no payloads, no endpoint probing.
// Equivalent to opening the homepage in a browser and inspecting response headers.
const target = process.argv[2] || "https://kun.uz";
const started = Date.now();
let res;
try {
  res = await fetch(target, {
    redirect: "follow",
    headers: { "user-agent": "Mozilla/5.0 DebugHunter passive header audit (single GET)" },
  });
} catch (e) {
  console.error(`Fetch failed for ${target}:`, e.message);
  process.exit(1);
}
const ms = Date.now() - started;
const h = res.headers;
const get = (n) => h.get(n);
const checks = [
  ["Content-Security-Policy", get("content-security-policy")],
  ["X-Frame-Options", get("x-frame-options")],
  ["Strict-Transport-Security", get("strict-transport-security")],
  ["X-Content-Type-Options", get("x-content-type-options")],
  ["Referrer-Policy", get("referrer-policy")],
  ["Permissions-Policy", get("permissions-policy")],
  ["Access-Control-Allow-Origin", get("access-control-allow-origin")],
  ["Server", get("server")],
  ["X-Powered-By", get("x-powered-by")],
];
console.log(`\n=== PASSIVE HEADER AUDIT (single GET, no probes) ===`);
console.log(`target : ${res.url}`);
console.log(`status : ${res.status} ${res.statusText}  ·  ${ms}ms`);
for (const [name, val] of checks) {
  console.log(`${val ? "PRESENT" : "MISSING"}  ${name}${val ? " = " + String(val).slice(0, 180) : ""}`);
}
const setCookie = h.getSetCookie ? h.getSetCookie() : (get("set-cookie") ? [get("set-cookie")] : []);
console.log(`cookies: ${setCookie.length} Set-Cookie header(s)`);
for (const c of setCookie.slice(0, 5)) {
  const flags = [];
  if (/;\s*Secure/i.test(c)) flags.push("Secure");
  if (/;\s*HttpOnly/i.test(c)) flags.push("HttpOnly");
  const ss = c.match(/SameSite=(\w+)/i);
  if (ss) flags.push("SameSite=" + ss[1]);
  console.log(`  - ${c.split(";")[0]} [${flags.join(", ") || "no Secure/HttpOnly/SameSite flags"}]`);
}
const missing = checks.filter(([, v]) => !v && !["Server", "X-Powered-By"].includes(checks.find(c => c[1] === v)?.[0]));
console.log(`\nNote: passive audit only — no brute-force, injection or access-control probes were sent to this third-party site.`);
