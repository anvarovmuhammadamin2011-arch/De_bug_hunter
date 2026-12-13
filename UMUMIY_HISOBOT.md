# DebugHunter AI — Umumiy Hisobot (Yangilangan, 13-dekabr 2026)

> Ushbu hisobot eski hisobot o‘rniga yozildi va loyihaning boshidan shu
> kungacha bajarilgan **barcha** ishlarni jamlaydi: mahsulot, frontend,
> backend, ma’lumotlar bazasi, skaner dvigateli, AI, SDK’lar (Node/Python),
> autentifikatsiya, to‘lov, xavfsizlik, deploy, test natijalari va
> qolgan ishlar.

---

## 1. Loyiha haqida

**DebugHunter AI** — dasturchilar uchun AI-quvvatli interaktiv ilova xavfsizligi
testi (IAST) va avtomatlashtirilgan penetratsion test platformasi.

**Ishlash prinsipi:**
1. Foydalanuvchi dashboard’da **bir martalik API kalit** (`dh_once_…`) oladi.
2. Ilovasiga 2 qatorlik SDK middleware ulaydi (Node.js yoki Python).
3. SDK ilova route’larini xaritaga tushirib, backendga handshake qiladi.
4. Tizim ilovani **haqiqiy HTTP hujumlar** bilan tekshiradi.
5. Gemini AI har bir topilmaga dalil + tayyor kod patch yozadi.
6. Hisobot saqlangach kalit **abadiy yonadi** (EXPIRED).

**Jonli manzil:** https://de-bug-hunter.onrender.com
**Repozitoriy:** github.com/anvarovmuhammadamin2011-arch/De_bug_hunter

## 2. Texnologiyalar va arxitektura

| Qism | Texnologiya |
|---|---|
| Frontend | React 19 + TypeScript + Vite + Tailwind CSS 4 + Lucide icons |
| Backend | Node.js + Express + TypeScript |
| Baza | Dual-mode: lokal SQLite (better-sqlite3) / Turso libSQL (async driver) |
| AI | Google Gemini (`@google/genai`, model zanjiri fallback bilan) |
| SDK Node | `@debughunter/agent` — nol bog‘liqlik, build → JS + type’lar |
| SDK Python | `debughunter-agent` — nol bog‘liqlik (faqat stdlib), ASGI + WSGI |
| Demo ilova | Express (`demo-vulnerable-app`) — ataylab zaif poligon |
| Deploy | Render bitta Web Service (API + build frontend bitta manzilda) |

Lokal muhit: frontend `:5173`, backend `:4000` (bu mashinada band bo‘lgani
uchun `:4100` — `.env`da ko‘rsatilgan).

## 3. Frontend

### Sahifalar
- **Landing (`/`)** — navbar (til almashtirgich bilan), hero (jonli kod/topilma
  kartasi), **o‘rgatuvchi video bo‘limi**, “How it Works”, “Security &
  Sandbox”, narxlar, CTA/footer
- **Auth (`/login`, `/register`)** — email/parol, GitHub/Google tugmalari
  (sozlanganida jonli, bo‘lmasa “tez orada” holati), ToS majburiy checkbox,
  ro‘yxatda avtomatik **bepul trial kalit**
- **Dashboard (`/dashboard`)** — faqat kirgan foydalanuvchiga:
  - Overview & New Scan: kalit yaratish, demo-scan, passiv audit,
    External DAST formasi, jonli skan monitori (qadamlar + terminal loglari)
  - Audit History: faqat o‘zining kalitlari/hisobotlari, o‘chirish tugmasi
  - Billing/Keys: kalitlar ro‘yxati, checkout tugmalari, CI token boshqaruvi,
    to‘lov webhook’i bo‘yicha ma’lumot
- **Hisobot (`/report/:keyId`)** — ball halqasi, executive summary, attack
  chain, fix tartibi, metrikalar, filtrlanadigan zaifliklar ro‘yxati,
  batafsil tahlil (dalil, business impact, vulnerable⇄patched kod, Copy Fix),
  Verify-Fix natijasi, Create Fix PR modal, trust badge, passed checks,
  ijrochi PDF (print) xulosasi
- **Docs (`/docs`)** — Express/attach/demo/raw-API/Python/CI tablari,
  maxfiylik, kalit hayotiy sikli, FAQ

### i18n (3 til)
Header’dagi **UZ | EN | RU** almashtirgich butun interfeysni tarjima qiladi
(navigatsiya, hero, bo‘limlar, dashboard, auth, hisobot sarlavha/tugmalari,
docs). Til localStorage’da saqlanadi. AI hosil qilgan topilma matnlari
AI javob tilida qoladi.

### Video
Landingda haqiqiy ekran yozuvi (39s): ro‘yxat → trial kalit → kalit yaratish →
jonli skan → AI hisobot → JWT topilmasi. O‘zbekcha ayol ovozi (Madina),
tugma nomlarini aytib turadigan animatsiyali subtitrlar, ichki subtitr treki.
Fayllar: `public/videos/how-it-works.mp4`, `poster.jpg`. Qayta yozish:
`scripts/record-demo.mjs`.

## 4. Backend va API

| Endpoint | Vazifasi |
|---|---|
| `GET /health` | Holat + AI rejimi |
| `POST /api/auth/register` · `login` · `GET /api/auth/me` | Hisoblar (scrypt hash, HS256 token, ToS majburiy, trial kalit) |
| `GET /api/auth/oauth/status` | OAuth qaysi provayder sozlanganini bildiradi |
| `GET /api/auth/github`, `/google` (+`/callback`) | OAuth oqimi (canonical callback manzillari) |
| `POST /api/keys/generate` | Bir martalik kalit mint (auth + rate-limit) |
| `GET /api/keys` · `DELETE /api/keys/:id` | O‘z kalitlari ro‘yxati / o‘chirish (maxfiylik) |
| `POST /api/agent/handshake` | SDK handshake → SCANNING qulflash → skan |
| `POST /api/agent/local-results` | Local Mode: SDK yuborgan topilmalarni AI tahlil |
| `POST /api/demo/run-scan` | Demo ilovani spawn qilib to‘liq oqim |
| `POST /api/scans/passive` | Passiv sarlavha auditi (bitta GET) |
| `POST /api/scans/external` | External DAST: crawl + to‘liq faol skan |
| `GET /api/scans/:keyId/status` | Jonli qadamlar/loglar/hisobot (egalik tekshiruvi) |
| `POST /api/scans/:keyId/verify` | Bepul Verify-Fix qayta tekshiruvi (auditga 1 ta) |
| `GET /api/reports/:id` | Hisobot |
| `POST /api/ci/token` · `DELETE` | Shaxsiy CI token yaratish/bekor qilish |
| `POST /api/ci/scan` | CI orqali skan boshlash (CI/JWT token bilan) |
| `POST /api/github/pr` | Haqiqiy GitHub Fix PR yaratish |
| `POST /api/webhooks/payments` | To‘lov webhook’i (HMAC, idempotent kalit mint) |
| `GET /api/badge/:keyId.svg` | Jonli “Verified Secure” nishoni |

**Skan navbati:** bir vaqtda max `DH_MAX_CONCURRENT_SCANS` (default 3) skan,
qolgani FIFO kutadi.

## 5. Ma’lumotlar bazasi

Dual-mode (`server/src/db.ts`):
- `TURSO_DATABASE_URL` bo‘lsa → **Turso/libSQL** bulutli baza (async)
- Bo‘lmasa → lokal SQLite fayl (`DH_DB_PATH` yoki `data/debughunter.db`)

**Jadvallar:**
- `users` — email, parol scrypt hash, ToS belgisi, `oauth_provider/oauth_id`,
  shifrlangan `github_access_token_enc`, `ci_token_hash`
- `audit_keys` — UUID, kalit **SHA-256 hash**, hint (maska uchun), egasi
  (`user_id`), `verify_of`, loyiha, status, sanalar
- `audit_reports` — target, ball, endpointlar, zaifliklar (dalil+patchlar bilan),
  summary/chain/remediation tartibi, passed checks, tekshiruvlar soni, AI nomi
- `payment_events` — webhook idempotentligi

**Kalitlar:** ochiq kalit faqat yaratilayotganda bir marta qaytadi; bazada
faqat hash. Eski ochiq kalitlar migratsiyada avtomatik hash’landi.

## 6. Skaner dvigateli — barcha testlar

**Faol testlar:**
1. Brute-force/rate-limit (15 tez login urinishi; 429 yo‘q = CRITICAL)
2. Unauthenticated access — token-siz 200 JSON (CRITICAL)
3. Soxta token (forged JWT) qabul qilinishi (CRITICAL)
4. SQLi/NoSQLi error-leakage — `'` va `[$ne]` payloadlar (HIGH)
5. Boolean-based SQLi — TRUE/FALSE juftlik natija farqi (HIGH)
6. Reflected XSS — `<svg onload=…>` aks etishi (HIGH)
7. Verbose errors — stack-trace sizishi, shu jumladan ASP.NET imzolari (MEDIUM)
8. JWT chuqur tahlil — javoblardagi tokenlar, `alg=none`, 28-so‘zlik lug‘at
   bilan secret yorish, `exp` yo‘qligi, forged-admin jonli tekshiruvi
9. Cookie auditi — sessiya cookie’larida Secure/HttpOnly/SameSite
10. Discovery — `/.env`, `/.git/config`, `/actuator/env`, OpenAPI/Swagger,
    `/metrics`, GraphQL… (10 yo‘l)
11. GraphQL introspection ochiqligi (HIGH)
12. SSRF + Open Redirect probelar (CRITICAL/MEDIUM)
13. Texnologiya fingerprinti (`X-Powered-By` va h.k.)
14. Sarlavhalar va CORS — CSP/X-Frame-Options (MEDIUM), HSTS (LOW),
    wildcard/aks etuvchi CORS (MEDIUM/LOW)

Har probe javobi “corpus”da to‘planib, JWT/cookie tahlillari shu corpusdan o‘qiladi.
Har bir javob (dalil: payload, statuslar, javob parchasi) hisobotga kiradi.

**Uch rejim:**
- **SDK Remote:** backend public/staging URL’ni skan qiladi
- **SDK Local:** tekshiruvlar mijoz mashinasida, server faqat AI tahlil qiladi
- **External DAST:** crawler (link/form/JS-bundle `/api/...` topish) + to‘liq skan
- **Passive:** bitta GET, faqat sarlavha/cookie (begona saytlar uchun xavfsiz)

## 7. AI tahlil (Gemini)

- `@google/genai`, model zanjiri: sozlangan model → `gemini-3.5-flash-lite`
  → `gemini-2.5-flash` (2.5 yangi kalitlarga yopilgani uchun fallback bor)
- Har topilma: sarlavha, severity, CWE, hujum vektori (dalil bilan),
  business impact, zaif kod namunasi, production-ready yamoq
- Umumiy: ball (0–100), **executive summary**, **attack chain**,
  **remediation tartibi**
- Gemini vaqtinchalik 503 bersa — lokal analitchi shu dalillardan hisoblaydi,
  hisobotda provayder nomi aniq yoziladi

## 8. SDK’lar

### Node (`sdk/`, `@debughunter/agent`)
- `debugHunterMiddleware({apiKey, serverUrl, mode})`,
  `attachDebugHunter(app, {...})` (boot’dan 2s keyin handshake)
- Route’lar `app._router.stack`dan; nol bog‘liqlik, self-contained type’lar
- Paket build qilingan (JS + `.d.ts`), tarball test loyihada o‘rnatilib
  remote+local rejimlar jonli sinovdan o‘tgan. **npm publish — hisob egasi tomondan qolgan**

### Python (`python-sdk/`, `debughunter-agent`)
- FastAPI/Starlette uchun `DebugHunterMiddleware` (ASGI), Django uchun
  `DjangoDebugHunterMiddleware` (settings: DEBUGHUNTER_API_KEY/MODE),
  Flask uchun WSGI varianti
- Remote handshake + Local Mode to‘liq (rate-limit, access, SQLi, XSS, headers)
- Jonli test: remote handshake, local skan (3 topilma), Django smoke-test — PASS.
  **PyPI publish — hisob egasi tomondan qolgan**

## 9. Auth, CI va to‘lov

- **Hisoblar:** email/parol (scrypt), HS256 sessiya; har foydalanuvchi faqat
  o‘z kalit/hisobotlarini ko‘radi (403 bilan tekshirilgan)
- **OAuth:** GitHub/Google client kalitlari bo‘lsa jonli ishlaydi; bo‘lmasa
  tugmalar “tez orada” holatida. GitHub tokeni shifrlanib saqlanadi va
  Fix PR’da avtomatik ishlatiladi
- **Trial:** yangi hisobga avtomatik **1 ta** “Free Trial Audit” kaliti
  (hisob boshiga qat’iy 1 ta — suiiste’mol himoyasi)
- **CI:** shaxsiy CI tokenlar (hash’da saqlanadi), `POST /api/ci/scan`,
  tayyor GitHub Actions shabloni (`examples/github-actions/debughunter.yml`)
  CRITICAL’da buildni to‘xtatadi
- **To‘lov webhook’i:** HMAC-SHA256 (raw body), idempotent eventlar,
  Lemon Squeezy/Paddle shakllari (custom_data.user_id, Team varianti = 5 kalit),
  checkout havolalariga user_id/email avtomatik biriktiriladi

## 10. Xavfsizlik va huquqiy qattiqlashtirish

- **SSRF himoya + DNS-pinning:** hostname hal qilinib, xususiy/loopback/
  link-local/metadata (169.254.169.254) manzillar bloklanadi; ulanish
  tekshirilgan IP’ga pin qilinadi (Host/SNI asl), redirect’lar har hopda
  qayta tekshiriladi. Istisno: backend o‘zi spawn qilgan demo va lokal dev
  (`DH_ALLOW_PRIVATE_TARGETS=true` — faqat lokal `.env`da)
- **Security headers** barcha javoblarda; **CORS** faqat localhost +
  ruxsat ro‘yxati; **rate-limit** auth/kalit endpointlarida (429 + Retry-After)
- **ToS checkbox** ro‘yxatda majburiy (faqat o‘z/rusxatli tizimlarni tekshirish)
- **Maxfiylik:** kalit/hisobotni o‘chirish funksiyasi; manba kodi yuklanmaydi —
  faqat route jadvali va HTTP dalillar
- O‘z backendimizga passiv audit: **98/100, 0 zaiflik**

## 11. Demo ilova (`demo-vulnerable-app`)

Ataylab zaif: rate-limit’siz login, auth’siz admin/users va orders (IDOR),
xato sizdiruvchi products, aks etuvchi XSS search, stack-trace’li items,
yoriq JWT (`/api/auth/demo-token`), himoyasiz session cookie. Skan: **13 topilma**.

## 12. Jonli test natijalari

| Nishon | Ball | Tekshiruv | Muhim topilmalar |
|---|---|---|---|
| Demo ilova (chuqur) | 5–15 | ~197 | Brute-force, IDOR×2, SQLi×2, XSS, JWT yorish + alg=none forge, cookie, fingerprint |
| OWASP Juice Shop (DAST) | 60 | 181 | SQLi `/rest/products/search`, GraphQL error-leak, verbose error |
| Zero Bank (DAST) | 88 | 192 | Sarlavhalar/CORS |
| pentest-ground.com | 91 | 226 | 52 endpoint topildi; faqat sarlavhalar |
| demo.testfire.net | 60 | 224 | 🔴 Login brute-force (15/15 o‘tdi), JSESSIONID flags |
| ginandjuice.shop | 88 | 222 | CSP/HSTS, AWSALB cookie |
| testasp.vulnweb.com | 60 | 160 | SQLi/error-leak, ASP.NET sessiya cookie, fingerprint |
| testaspnet.vulnweb.com | 68 | 160 | SQLi/error-leak, fingerprint |
| xss-game.appspot.com | 48 | 136 | Seed 500’lar HIGH deb belgilangan*; DOM-XSS topilmadi |
| testphp / testhtml5 vulnweb | — | — | Ikki tarmoqdan ham timeout (server datacenter IP’lardan ulanmaydi) |
| kun.uz (passiv) | 91 | 8 | CSP yo‘qligi, cookie HttpOnly |
| uzum.uz (passiv) | 91 | 7 | CSP/XFO/nosniff/HSTS yetishmaydi |

\* Ba’zi seed endpointlardagi 500’lar “SQLi” deb belgilanishi mumkin — tuning signali.

**Boshqa tasdiqlar:** auth izolyatsiyasi (15/15 PASS), webhook imzo/idempotentlik,
Lemon Team = 5 kalit, CI token oqimi, Python SDK (remote+local+Django),
npm tarballdan consumer test, Turso/libSQL rejimi restart persistensiyasi,
SSRF bloklari (loopback/metadata), Verify-Fix (hali bor = STILL PRESENT, 2-marta 409).

## 13. Ishga tushirish

```bash
npm install
npm run server     # backend (port .env: SERVER_PORT yoki 4000)
npm run dev        # frontend :5173
npm run demo       # ixtiyoriy: zaif demo ilova :4001
npm run build
npm run typecheck:server
```

**Render (bitta Web Service):** Build `npm install --include=dev && npm run build`,
Start `npm run server`, Root Directory bo‘sh, Branch `main`, Region Frankfurt.
`render.yaml` blueprint ham repoda (secretlar uchun generate/sync maydonlari bilan).

**Asosiy env’lar:** `GEMINI_API_KEY`, `GEMINI_MODEL`, `AUTH_SECRET`,
`PAYMENTS_WEBHOOK_SECRET`, `DEBUGHUNTER_CI_TOKEN`, `TURSO_DATABASE_URL`,
`TURSO_AUTH_TOKEN`, `GITHUB_CLIENT_ID/SECRET`, `GOOGLE_CLIENT_ID/SECRET`,
`DH_MAX_CONCURRENT_SCANS`, `VITE_CHECKOUT_*_URL`, `FRONTEND_ORIGIN`.
(`DH_ALLOW_PRIVATE_TARGETS` production’da **yozilmaydi**.)

> Holat eslatmasi: ushbu hisobot yozilgan paytda `/health` Renderdan
> `"ai":"local-fallback"` qaytarayotgan edi — ya’ni Render Environment’ga
> Gemini kaliti hali yozilmagan. Lokal muhitda `"ai":"gemini"` ishlaydi.

## 14. Fayl xaritasi

```
src/                 React frontend (App.tsx, api.ts, i18n.ts)
server/src/          Express backend (index.ts, db.ts, auth.ts, scanner.ts,
                     ai.ts, ssrf.ts, crawler.ts, passive.ts, types.ts)
sdk/                 @debughunter/agent (Node SDK manbasi + package.json)
python-sdk/          debughunter-agent (Python SDK: debughunter_agent/)
demo-vulnerable-app/ Ataylab zaif demo ilova
examples/            GitHub Actions CI shabloni
scripts/             record-demo.mjs (video yozish), passive-check.mjs
marketing/           Launch matnlari (UZ/EN), beta pack, demo skrinshotlar,
                     poligon natijalari
public/videos/       Landing videosi (ovozli + subtitr) va poster
data/                Lokal SQLite (gitignore’da)
render.yaml          Render blueprint
.env.example         Barcha env’lar ro‘yxati (qiymatsiz)
```

## 15. Hali qolgan ishlar (kod emas — hisob/kalit tomondan)

1. **npm publish:** `cd sdk && npm login && npm publish --access public` (scope uchun `debughunter` org yoki nomni o‘zgartirish)
2. **PyPI publish:** `cd python-sdk && python -m build && twine upload dist/*` (pypi.org hisobi kerak)
3. **Render env’lari:** GEMINI kaliti, `AUTH_SECRET`, `PAYMENTS_WEBHOOK_SECRET`, `DEBUGHUNTER_CI_TOKEN` — keyin `/health`da `"ai":"gemini"` chiqishi kerak
4. **OAuth ilovalar:** GitHub/Google client id+secret (callback:
   `/api/auth/github/callback`, `/api/auth/google/callback`)
5. **To‘lov provayderi:** Lemon Squeezy/Paddle yoki Payme/Click hisob + mahsulotlar; webhook secret’ini yozish
6. **Turso (ixtiyoriy, baza abadiyligi):** bepul hisob → `TURSO_DATABASE_URL/TOKEN` env’ga yozish (kod tayyor)
7. **Haqiqiy GitHub PR sinovi:** o‘zingizning tokeningiz bilan bir marta jonli PR (xato yo‘li sinovdan o‘tgan)
8. **Beta test:** 5–10 dasturchi (Express/Nest/FastAPI/Django) — fikrlar asosida keyingi iteratsiya (`marketing/BETA_TESTER_PACK.md`)
9. **Kelajak (masshtab):** Redis+BullMQ navbat (hozir in-memory, max 3), DOM-XSS brauzer tahlili, CSRF testi, testphp’ga boshqa tarmoqdan qayta urinish