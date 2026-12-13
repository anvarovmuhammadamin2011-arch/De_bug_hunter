# Poligon Saytlarda External DAST Test Natijalari

> DebugHunter External DAST rejimi qonuniy zaif poligonlarda (begona real
> saytlarda emas) sinab ko‘rildi. Skanlar lokal backend orqali yurgizildi;
> ballar Gemini AI tomonidan qo‘yilgan (ayrimlarida, Gemini 503 berganda,
> lokal tahlilchidan ham o‘tgan — hisobotda provayder yozilgan).

| # | Sayt | Holat | Ball | Tekshiruvlar | Asosiy topilmalar |
|---|---|---|---|---|---|
| 1 | testphp.vulnweb.com | ❌ Ulanmadi | — | — | Lokal tarmoqdan ham, Renderdan ham timeout (server datacenter IP’lardan ulanayotgani yo‘q) |
| 2 | testasp.vulnweb.com | ✅ Skanlandi | **60** | 160 | HIGH SQLi/error-leak `/`, MEDIUM session cookie (ASPSESSIONID…), MEDIUM headers, LOW X-Powered-By ASP.NET, LOW HSTS |
| 3 | testaspnet.vulnweb.com | ✅ Skanlandi | **68** | 160 | HIGH SQLi/error-leak `/`, MEDIUM headers, LOW fingerprint + HSTS |
| 4 | testhtml5.vulnweb.com | ❌ Ulanmadi | — | — | Timeout (testphp bilan bir xil infratuzilma) |
| 5 | juice-shop.herokuapp.com | ✅ Skanlandi | **60** | 181 | HIGH SQLi `/rest/products/search`, HIGH `/api/graphql` error-leak, MEDIUM verbose error `/api/login`, headers, CORS |
| 6 | zero.webappsecurity.com | ✅ Skanlandi | **88** | 192 | MEDIUM headers, LOW HSTS, LOW permissive CORS (Render orqali) |
| 7 | pentest-ground.com | ✅ Skanlandi | **91** | 226 | 52 endpoint topildi; faqat MEDIUM headers + LOW HSTS |
| 8 | demo.testfire.net (Altoro) | ✅ Skanlandi | **60** | 224 | 🔴 CRITICAL login brute-force (`/login.jsp`, 15/15 o‘tdi), MEDIUM JSESSIONID cookie flags, headers, HSTS |
| 9 | ginandjuice.shop (PortSwigger) | ✅ Skanlandi | **88** | 222 | MEDIUM CSP yo‘qligi, LOW HSTS, LOW AWSALB cookie HttpOnly (load-balancer cookie — amaliy xavfi past) |
| 10 | xss-game.appspot.com (Google) | ✅ Skanlandi | **48** | 136 | HIGH seed endpointlarda 500/xato sizishi* , MEDIUM headers, LOW HSTS. **DOM/fragment XSS topilmadi** — o‘yin darajalari fragment asosida, HTTP aks ettirish bilan aniqlanmaydi |

\* xss-game’dagi HIGH yozuvlarning bir qismi seed yo‘llarida server 500 qaytargani uchun belgilandi — bular “500 xato sahifasi sizishi” sifatida o‘qilishi kerak, tasdiqlangan SQLi emas. Bu — keyingi tuning uchun aniq false-positive signali.

## Xulosalar
- **Eng kuchli tasdiqlar:** Juice Shop SQLi, Testfire login brute-force (CRITICAL, 15/15), testasp/testaspnet error-leak + ASP.NET fingerprint
- **Crawler kuchi:** pentest-ground’da 52 endpoint, o‘z backendimizda 21 endpoint topildi (JS bundle + link/form crawl)
- **Zaif tomonlar (halol):**
  - vulnweb oilasining bir qismi (testphp/testhtml5) IP’dan timeout — infra tomondan yopiq
  - DOM-based XSS (xss-game darajalari) HTTP-probe bilan aniqlanmaydi — brauzer render tahlili kerak (v2.0)
  - CSRF testi dvigatelda hali yo‘q (testasp’da kutilgan edi)
  - Seed endpointlardagi 500’lar ba’zan SQLi deb belgilanishi mumkin — false-positive tuning kerak
- Himoya: barcha skanlarda SSRF guard ishladi (faqat public poligonlar), har bir skan uchun kalit yondi (EXPIRED)
