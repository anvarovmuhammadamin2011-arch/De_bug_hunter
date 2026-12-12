# DebugHunter AI — Umumiy hisobot: qilingan barcha ishlar

> Bu hujjat loyihaning boshidan shu kungacha amalga oshirilgan barcha ishlarni jamlangan holda yozib beradi: frontend, backend, SDK, skaner dvigateli, AI, auth, to‘lov webhook’i, xavfsizlik, testlar va deploy.

---

## 1. Loyiha nima?

**DebugHunter AI** — dasturchilar uchun AI-quvvatli IAST / avtomatlashtirilgan penetration-testing platformasi.

**Ishlash prinsipi:**
1. Mijoz dashboard’da **bir martalik API kalit** (`dh_once_…`) yaratadi.
2. Ilovasiga 2 qatorlik SDK middleware ulaydi (`@debughunter/agent`).
3. SDK ilova route’larini xaritaga tushirib, backendga handshake yuboradi.
4. Backend ilovani **haqiqiy HTTP hujumlar** bilan tekshiradi (brute-force, IDOR, SQLi, XSS, JWT…).
5. Gemini AI topilmalarni tahlil qilib, **nusxa-ko‘chirishga tayyor kod patchlar** yozadi.
6. Hisobot saqlangach, kalit **abadiy yondiriladi** (EXPIRED) — qayta ishlatish 403 beradi.

## 2. Texnologiyalar va arxitektura

| Qism | Texnologiya |
|---|---|
| Frontend | React 19 + TypeScript + Vite + Tailwind CSS 4 + Lucide icons |
| Backend | Node.js + Express 5 + TypeScript (tsx bilan ishga tushadi) |
| Ma’lumotlar bazasi | SQLite (better-sqlite3), `data/debughunter.db` |
| AI | Google Gemini (`@google/genai`, model zanjiri: `gemini-3.5-flash-lite` → `gemini-2.5-flash`) |
| SDK | TypeScript paket `@debughunter/agent` (nol runtime bog‘liqlik, build → JS + `.d.ts`) |
| Demo ilova | Express (`demo-vulnerable-app`, ataylab zaif) |

**Bitta servis rejimi (production):** backend build qilingan frontendni ham beradi — bitta URL’da sayt + API. Lokal rejimda: frontend `:5173`, backend `:4000` (bu mashinada 4000 band bo‘lgani uchun `:4100` ishlatilgan, `.env`da ko‘rsatilgan).

**Jonli manzil:** https://de-bug-hunter.onrender.com

## 3. Frontend sahifalar

- **Landing (`/`)** — navbar, hero (Node/Python kod + jonli test kartalari), “How it Works” (3 qadam), “Security & Sandbox”, narx variantlari (Starter $19 / Pro $49 / Team $149), CTA + footer.
- **Auth (`/login`, `/register`)** — email/parol, ro‘yxatda majburiy ToS checkbox (“faqat o‘z/rusxatli tizimimni tekshiraman”).
- **Dashboard (`/dashboard`)** — login talab qilinadi:
  - Sidebar: Overview & New Scan, Audit History, Billing/Keys, SDK Documentation
  - Loyiha nomi + framework tanlash, **Generate One-Time API Key** (haqiqiy backend kaliti)
  - **Run Real Scan on Demo App** — backend demo ilovani ishga tushirib, jonli skan qiladi
  - **Passive header audit** — istalgan public URL’ga bitta GET bilan sarlavha tekshiruvi
  - **External DAST scan** — public URL’ni crawl qilib to‘liq faol tekshiruv
  - **Live Scan Monitor** — backenddan keladigan qadamlar + terminal loglari (polling)
  - Audit History jadvali (faqat o‘z kalitlaringiz), o‘chirish tugmasi (ma’lumotni butunlay o‘chirish)
  - Billing bo‘limida to‘lov webhook’ini ulash bo‘yicha ma’lumot
- **Hisobot (`/report/:keyId`)** — eng asosiy sahifa:
  - Ball halqasi (0–100), “Key Burned & Expired” belgisi, Export PDF (ijrochi xulosali print/PDF)
  - **AI Executive Summary**, **Probable Attack Chain**, **Fix in this order** tugmalari
  - Metrikalar: Critical / High / Medium / Low / Passed Checks (filtrlash shu kartalardan ham ishlaydi)
  - Topilgan endpointlar ro‘yxati
  - Chapda filtrlanadigan zaifliklar ro‘yxati, o‘ngda batafsil tahlil:
    hujum qanday amalga oshgani (dalil: so‘rov, status kodlar, javob parchasi),
    biznes ta’siri, **Vulnerable Code ⇄ AI Patched Code** tablari, `Copy Fix` tugmasi, “Mark as Fixed”
  - **Re-Scan / Verify Fix** — bepul qayta tekshirish, natija: FIXED / STILL PRESENT / NEW
  - **Create Fix PR** — GitHub PR yaratish modal oynasi
  - **Trust Badge** — jonli SVG nishon + nusxalash tugmasi
  - O‘tgan tekshiruvlar (passed checks) ro‘yxati
- **SDK hujjatlari (`/docs`)** — Express/attach/demo/raw-API tablari, maxfiylik va kalit hayotiy sikli diagrammasi, FAQ.

## 4. Backend API (`/api/...`)

| Endpoint | Vazifasi |
|---|---|
| `GET /health` | Holat + AI rejimi |
| `POST /api/auth/register` / `login` / `GET /api/auth/me` | Hisoblar (scrypt hash, HS256 token, ToS majburiy) |
| `POST /api/keys/generate` | Bir martalik kalit mint (auth kerak, rate-limit bor) |
| `GET /api/keys` | Foydalanuvchining kalitlari (izolyatsiya bilan) |
| `DELETE /api/keys/:id` | Kalit + hisobotni butunlay o‘chirish (egasi) |
| `POST /api/agent/handshake` | SDK handshake: kalitni tekshiradi, `SCANNING`ga qulflaydi, skanni boshlaydi |
| `POST /api/agent/local-results` | Local Mode: SDK yuborgan topilmalarni AI tahlilga beradi |
| `POST /api/demo/run-scan` | Demo ilovani ishga tushirib to‘liq oqimni yurgizadi |
| `POST /api/scans/passive` | Passiv sarlavha auditi (bitta GET) |
| `POST /api/scans/external` | External DAST: crawl + to‘liq faol skan |
| `GET /api/scans/:keyId/status` | Jonli qadamlar, loglar, tayyor hisobot (egalik tekshiruvi bilan) |
| `POST /api/scans/:keyId/verify` | Bepul Verify-Fix qayta tekshiruvi (har auditga 1 ta) |
| `GET /api/reports/:id` | Hisobotni olish |
| `POST /api/github/pr` | GitHub’da haqiqiy Fix PR yaratish |
| `POST /api/webhooks/payments` | To‘lov webhook’i: HMAC imzo + idempotent kalit mint |
| `GET /api/badge/:keyId.svg` | Jonli “Verified Secure” nishoni (public SVG) |

## 5. Ma’lumotlar bazasi (SQLite)

- **`users`** — email, ism, scrypt parol hash, ToS belgisi, yaratilgan sana
- **`audit_keys`** — id (UUID), kalit **SHA-256 hash**, 14-belgili hint (maska uchun), `user_id` (egasi), `verify_of` (qaysi auditning verify kaliti), project nomi, status (`READY` → `SCANNING` → `EXPIRED`), `createdAt/usedAt`
- **`audit_reports`** — target URL, ball, topilgan endpointlar (JSON), zaifliklar (JSON: dalillar + patchlar bilan), executive summary, attack chain, remediation tartibi, passed checks, tekshiruvlar soni, AI provayderi
- **`payment_events`** — webhook idempotentligi uchun

**Kalit xavfsizligi:** ochiq kalit bazada umuman saqlanmaydi — faqat hash. Eski ochiq kalitlar ham ishga tushishda avtomatik hash’landi (tekshirildi: 11/11 hash’da).

## 6. Skaner dvigateli — barcha testlar

**Faol testlar (SDK ulangan yoki External DAST ilovalar uchun):**
1. **Brute-force / rate-limit** — login route’lariga 15 ta tez xato urinish (429/lockout yo‘qligi = CRITICAL)
2. **Unauthenticated access (Broken Access Control)** — token-siz GET; 200 + JSON ma’lumot = CRITICAL
3. **Soxta token** — imzosiz JWT bilan kirish mumkinligini tekshirish (CRITICAL)
4. **SQLi / NoSQLi** — `'` va `[$ne]` payloadlar: 500 va DB-xato imzulari (HIGH)
5. **Boolean-based SQLi** — `OR '1'='1` vs `OR '1'='2` natija o‘lchami farqi (HIGH)
6. **Reflected XSS** — `<svg onload=…>` payload aks etishi (HIGH)
7. **Verbose errors** — buzilgan inputda stack-trace sizishi (MEDIUM)
8. **JWT chuqur tahlil** — javoblardagi tokenlarni topish, `alg=none`, 28-so‘zlik lug‘at bilan **secret yorish**, `exp` yo‘qligi, soxta admin token bilan jonli tekshirish (CRITICAL/HIGH/MEDIUM)
9. **Cookie auditi** — sessiya cookie’larida Secure/HttpOnly/SameSite (MEDIUM/LOW)
10. **Discovery** — `/.env`, `/.git/config`, `/actuator/env`, OpenAPI/Swagger, GraphQL, `/metrics` kabi 10 ta maxfiy yo‘l
11. **GraphQL introspection** — `{__schema}` so‘rovi ochiqligi (HIGH)
12. **SSRF + Open Redirect** — `?url=`/`?redirect=` parametrlariga metadata va tashqi manzil yuborish (CRITICAL/MEDIUM)
13. **Texnologiya fingerprinti** — `X-Powered-By` sizishi (LOW)
14. **Sarahars & CORS** — CSP/X-Frame-Options (MEDIUM), HSTS (LOW), wildcard/aks etuvchi CORS (MEDIUM/LOW)

**Passiv audit:** bitta GET — sarlavhalar va cookie bayroqlari (begona saytlar uchun xavfsiz).

**External DAST crawl:** bosh sahifa + havolalar + formalar + SPA JS bundlelaridagi `/api/...`, `/rest/...` yo‘llari (cheklovlar: 80 endpoint, bir xil origin).

## 7. AI tahlil (Gemini)

- `@google/genai`, model zanjiri (eski model yopilgani uchun fallback: `gemini-3.5-flash-lite` → `gemini-2.5-flash`)
- Qattiq tizim prompti: ball hisoblash, har topilmaga hujum vektori (dalil bilan), biznes ta’siri, zaif kod namunasi, production-ready yamoq
- Qo‘shimcha: **executive summary**, **attack chain** (zanjir) va **remediation tartibi**
- Gemini ishlamasa (masalan 503) — shu dalillardan deterministik lokal tahlilga tushib ketadi, hisobotda provayder nomi yozilib turadi

## 8. SDK (`@debughunter/agent`)

- `debugHunterMiddleware({ apiKey, serverUrl, mode })` va `attachDebugHunter(app, {...})` (boot’dan 2 soniyada handshake)
- Route’larni `app._router.stack`dan avtomatik oladi, portni soketdan biladi
- **Remote mode:** backend public/staging URL’ni skan qiladi
- **Local mode:** tekshiruvlar mijoz mashinasida bajariladi, faqat natijalar ketadi (localhost ilovalar uchun)
- Nol runtime bog‘liqlik; types o‘zi ichida (mijozda `@types/express` shart emas)
- Paket build qilingan holatda tekshirilgan: alohida test loyihaga tarballdan o‘rnatildi, handshake + to‘liq skan + kalit yonishi jonli tasdiqlandi

## 9. Demo ilova (`demo-vulnerable-app`)

Ataylab zaif: rate-limit’siz login, auth’siz admin/users va orders (IDOR), xato sizdiruvchi products, aks etuvchi XSS search, stack-trace’li items, yoriq JWT (`/api/auth/demo-token`), himoyasiz session cookie — barchasi chuqur skanda topilishi uchun.

## 10. Xavfsizlik va huquqiy himoya

- **SSRF himoyasi:** skaner manzillari DNS hal qilinib, xususiy/loopback/link-local (shu jumladan cloud metadata `169.254.169.254`) bloklanadi. Istisno faqat: backend o‘zi spawn qilgan demo, yoki lokal dev’da `DH_ALLOW_PRIVATE_TARGETS=true`
- **Auth izolyatsiyasi:** har foydalanuvchi faqat o‘zining kalit/hisobotini ko‘radi (403 bilan tekshirilgan)
- **Rate-limit:** auth va kalit endpointlarida; **CORS:** faqat localhost + ruxsat ro‘yxati; **security headers:** barcha javoblarda (CSP, XFO DENY, nosniff, Referrer, Permissions, HTTPSda HSTS)
- **ToS checkbox:** ro‘yxatda majburiy — “faqat o‘zimga tegishli/rusxatli tizimlarni tekshiraman”
- **O‘z-o‘zini skan:** backendning o‘ziga passiv audit — **98/100, 0 zaiflik**
- ESLATMA (cheklov): DNS-rebinding (TOCTOU) ga qarshi to‘liq himoya hali yo‘q

## 11. Jonli test natijalari (dalil bilan)

| Test | Natija |
|---|---|
| Demo ilova — chuqur skan | **12 topilma, 58 tekshiruv** (3 Critical, 4 High, 3 Medium, 2 Low), Gemini balli 15/100 |
| OWASP Juice Shop (External DAST) | **60/100, 181 tekshiruv** — SQLi `/rest/products/search`, GraphQL xato sizishi, sarlavha/CORS topilmalar |
| kun.uz (passiv) | **91/100** — faqat CSP yo‘qligi (MEDIUM) + cookie HttpOnly (LOW); qolgani bor |
| uzum.uz (passiv) | **91/100** — CSP/X-Frame-Options/X-Content-Type-Options yo‘q (bitta MEDIUM), HSTS yo‘q (LOW) |
| Acunetix testphp.vulnweb.com | Bu tarmoqdan ulanmadi (timeout) — Renderdan qayta urinish mumkin |
| Auth izolyatsiyasi | 15/15 PASS (boshqa foydalanuvchi kalitni ko‘rolmaydi, 403) |
| Payment webhook | Imzo + idempotentlik + yomon imzo rad etilishi — PASS |
| Verify-Fix | Demo’da: 13/13 topilma hali borligi tasdiqlandi, ikkinchi verify 409 |
| Local Mode (npm tarballdan) | Handshake + Gemini skan + kalit yonishi — PASS |
| SSRF | Loopback va metadata manzillari bloklandi; public sayt va demo o‘tmoqda |
| GitHub PR | Soxta token bilan xato yo‘li tekshirildi (GitHub 401 → aniq xabar); haqiqiy token bilan hali sinanmadi |

## 12. Deploy va ishga tushirish

**Lokal:**
```bash
npm install
npm run server   # terminal 1 — backend (PORT .envdan, default 4000)
npm run dev      # terminal 2 — frontend :5173
npm run demo     # terminal 3 — zaif demo ilova (ixtiyoriy)
npm run build && npm run typecheck:server
```

**Render (bitta Web Service):**
- Build: `npm install --include=dev && npm run build` · Start: `npm run server`
- Root Directory bo‘sh, Branch `main`, Region Frankfurt
- Env: `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `AUTH_SECRET` (uzun tasodifiy), `PAYMENTS_WEBHOOK_SECRET`, ixtiyoriy `DEBUGHUNTER_CI_TOKEN`
- ⚠️ Doimiy tekshiruv: `/health`da `"ai":"gemini"` chiqishi kerak (chiqmasa kalit Render’ga yetib bormagan)
- Free tarifda SQLite ephemeral (redeploy’da tozalanadi) va servis uxlaydi; paid tarifda persistent disk + `DH_DB_PATH` bilan saqlanadi

**Muhim env o‘zgaruvchilar:** `SERVER_PORT/PORT`, `VITE_API_URL` (faqat dev), `GEMINI_API_KEY`, `GEMINI_MODEL`, `AUTH_SECRET`, `PAYMENTS_WEBHOOK_SECRET`, `DEBUGHUNTER_CI_TOKEN`, `DH_ALLOW_PRIVATE_TARGETS` (faqat lokal dev), `DH_DB_PATH`, `FRONTEND_ORIGIN` (CORS uchun).

## 13. GitHub holati

Repo: **github.com/anvarovmuhammadamin2011-arch/De_bug_hunter** — barcha ishlar commit-commit bilan push qilingan. `.env` va `data/` repo’ga **kirmaydi** (gitignore’da, kalit izi har pushda tekshirilgan).

## 14. Hali qolgan ishlar (keyingi bosqich)

1. **npm publish** — paket tayyor va sinovdan o‘tgan; faqat sizning npm hisobingiz (login) va scope (`@debughunter` org yoki nomni o‘zgartirish) kerak. Buyruq: `cd sdk && npm publish --access public`
2. **PyPI (Python SDK)** — FastAPI/Django uchun hali yozilmadi
3. **OAuth (GitHub/Google)** — hozir email/parol; OAuth keylari bo‘lsa ulanadi
4. **To‘lov provayderi hisoblari** — webhook tayyor; Lemon Squeezy/Paddle yoki Payme/Click hisobini ochib, secretni yozish kerak
5. **Real GitHub PR testi** — sizning fine-grained tokeningiz bilan bir marta jonli sinash
6. **Beta test** — 5–10 dasturchi bilan Express/Nest/FastAPI/Django’da sinov, Gemini patchlar ishlashini tekshirish (README’dagi checklist)
7. **Testphp poligoni** — bu tarmoqdan ulanmadi; Renderdan External DAST bilan qayta urinish
8. **Production qattiqlashtirish** — Render’da `AUTH_SECRET` va `PAYMENTS_WEBHOOK_SECRET` yozish, persistent disk ixtiyoriy, DNS-rebinding’dan to‘liq himoya, skan navbati (Redis/BullMQ) masshtab uchun
