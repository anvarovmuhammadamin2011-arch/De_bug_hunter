# Beta Tester Pack — birinchi 5–10 foydalanuvchi uchun

> Kod muzlatildi. Yangi funksiyalar yozilmaydi — avval real foydalanuvchilar
> ilovani ishlatib ko‘rib, qaysi joy tushunarsiz/kerakligini aytadi.

## Testerlarga yuboriladigan xabar (nusxa-ko‘chirish)

### O‘zbekcha (Telegram/DM)
Salom! Men DebugHunter AI’ni ishga tushirdim — backendga 2 qator SDK qo‘shasiz, tizim uni real hujumlar bilan “buzib ko‘radi” (SQLi, IDOR, brute-force, JWT…) va tayyor tuzatish kodini beradi. Skan tugagach kalit o‘zi yonib ketadi.

Sizni beta-testerga taklif qilaman: ro‘yxatdan o‘tsangiz 1 ta audit kaliti **bepul** beriladi.
👉 https://de-bug-hunter.onrender.com

5 daqiqa vaqt ajrating, ilovangizni ulab ko‘ring. Eng muhimi — fikringiz: qayerda tushunarsiz bo‘ldi, patchlar ishladimi, SDK qiyinchilik tug‘dirmadimi. Halol tanqid bo‘lsa undan ham yaxshi 😊

### English (DM/email)
Hi! I just launched DebugHunter AI — a 2-line SDK that pentests your own running API (brute-force, IDOR, SQLi, XSS, JWT cracking) and returns AI-written patches, then burns the one-time key.

I’m looking for 5–10 beta testers. Register and you get 1 free audit key:
👉 https://de-bug-hunter.onrender.com

If you try it: which framework did you use, did the patches actually apply cleanly, and what was confusing? Honest feedback (especially negatives) is gold. Thanks!

## Tester o‘tadigan qadamlar (5 daqiqa)
1. https://de-bug-hunter.onrender.com/register — hisob yarating (trial kalit avtomatik beriladi)
2. O‘z staging/local ilovasiga SDK ulang:
   - Node: `npm install @debughunter/agent` + `app.use(debugHunterMiddleware({ apiKey, serverUrl: "https://de-bug-hunter.onrender.com", mode: "local" }))`
   - Python: `pip install debughunter-agent` + `app.add_middleware(DebugHunterMiddleware, api_key=…, mode="local")`
   - Yoki SDK’siz: Dashboard → External DAST ga o‘z staging URL’ingizni yozing
3. Ilovani ishga tushiring, dashboard’da Live Scan Monitor’ni kuzating
4. Hisobotni oching: dalillar tushunarli-mi? Patchni loyihangizga qo‘yib ko‘ring — ishladimi?
5. Quyidagi jadvalni to‘ldirib yuboring

## Fikr yig‘ish jadvali (nusxa olib to‘ldiriladi)
| Tester | Framework | SDK rejimi | Topilmalar aniqmi? | Patch ishladimi? | Eng katta noqulaylik | Taklif |
|---|---|---|---|---|---|---|
|  | Express / FastAPI / Django / Nest / boshqa | local / remote / DAST | ha/yo‘q | ha/qisman/yo‘q |  |  |
|  |  |  |  |  |  |  |

## Yozib olish kerak bo‘lgan savollar
1. Qayerda to‘xtab qoldingiz yoki tushunmagingiz bo‘ldi?
2. AI bergan patchlar sintaksis jihatdan to‘g‘rimi, loyihangizga joylasizmi?
3. Yolg‘on ijobiy (false positive) topilmalar bo‘ldimi?
4. SDK ilovangizni sekinlashtirdimi yoki xato berdim i?
5. Qaysi framework uchun SDK yetishmayapti?
6. Shu xizmatga pul to‘lashingiz uchun nima yetishmaydi?

## Go-live oldidan Render’da tekshirish ro‘yxati (egasi uchun)
- [ ] Environment: `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `AUTH_SECRET`, `PAYMENTS_WEBHOOK_SECRET`
- [ ] `/health`da `"ai":"gemini"` chiqyaptimi?
- [ ] `DEBUGHUNTER_CI_TOKEN` (CI uchun), OAuth xohlasa `GITHUB_CLIENT_ID/SECRET`, `GOOGLE_CLIENT_ID/SECRET`
- [ ] `DH_ALLOW_PRIVATE_TARGETS` **yozilmagan** (production’da himoya yoqiq)
- [ ] Baza: Turso env’lari yoki persistent disk (`DH_DB_PATH`) — aks holda redeploy’da ma’lumot o‘chadi
- [ ] `cd sdk && npm publish --access public` (npm login bilan)
