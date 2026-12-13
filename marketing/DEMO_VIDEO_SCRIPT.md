# 60-Soniyalik Demo Video Ssenariysi (Screen Recording)

**Format:** 16:9, 1080p. OBS yoki Loom. Ovoz: sizning ovozingiz yoki tayyor TTS.
**Tayyorgarlik (yozishdan oldin):**
- Render’da `GEMINI_API_KEY` + `GEMINI_MODEL=gemini-3.5-flash-lite` env’lari yozilgan bo‘lsin (`/health`da `"ai":"gemini"` chiqishi kerak) — bo‘lmasa lokalda yozing: `npm run server` + `npm run dev` + `npm run demo`
- Yangi test hisob bilan kiring (demo email: `demo@yourproject.local`)
- Tayyor skrinshotlar (shortcut): `marketing/demo-screenshots/01…05.png`

| Vaqt | Ekran harakati | Ovoz / matn |
|---|---|---|
| **0:00–0:10** Hook | Dashboard ochiq. Kursor **Generate One-Time API Key** tugmasiga boradi, bosadi, kalit chiqadi | “Ko‘pchilik dasturchilar saytini deploy qiladi, lekin admin endpointlari ochiq qolganini yoki login sahifasi brute-force qilinishini bilmaydi. Keling, buni xakerlardan oldin AI bilan sinab ko‘ramiz.” |
| **0:10–0:25** SDK | VS Code’da kichik Express ilova (`demo-vulnerable-app/server.ts` yoki o‘zingizning kichik serveringiz). 2 qator qo‘shiladi: import + `app.use(debugHunterMiddleware({ apiKey, mode: "local" }))`, ilova ishga tushiriladi, terminalda `handshake accepted` chiqadi | “Bir martalik kalitni olamiz, backendga atigi 2 qator SDK qo‘shamiz. Hech qanday murakkab sozlama yo‘q.” |
| **0:25–0:45** Jonli hujum | Dashboard’da **Run Real Scan on Demo App** (yoki SDK scan) — Live Scan Monitor: terminalda `brute-force probe`, `JWT secret`, `XSS payload reflected` loglari oqadi. Keyin **View AI Security Report** bosiladi, JWT topilmasi ochilib patched code ko‘rinadi | “Tizim o‘zi endpointlarni topdi, loginni brute-force qildi va JWT secret’ni yorib kirdi. Mana — aniq dalillar va Gemini AI yozib bergan tayyor tuzatish kodi.” |
| **0:45–0:60** PR + yonish | **Create Fix PR** tugmasi (repo + token oldindan kiritilgan holatda) → GitHub’da ochilgan PR brauzerda ko‘rinadi. Orqaga dashboard: kalit statusi **EXPIRED (USED)** | “Bitta tugma bilan GitHub’da Fix PR ochamiz. Audit tugashi bilan kalit abadiy yonib ketadi — 100% xavfsiz. Bepul sinab ko‘ring: de-bug-hunter.onrender.com” |

**Yozish maslahatlari:**
- Kursor harakatini sekin qiling; har tugma bosilishidan oldin 0.5s pauza
- Ekran yozuvida 125% zoom (matn o‘qilishi uchun)
- Oxirgi kadrda 3 soniya: loyiha logotipi + URL (`de-bug-hunter.onrender.com`) + “1 ta bepul audit”
- Muqova rasmi sifatida: `04-report.png` yoki `05-jwt-finding.png`
- Caption/subtitr qo‘shing (ko‘pchilik tovushsiz ko‘radi)
