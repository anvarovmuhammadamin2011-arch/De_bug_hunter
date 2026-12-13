export type Lang = "uz" | "en" | "ru";

function initialLang(): Lang {
  try {
    const v = localStorage.getItem("dh_lang");
    if (v === "uz" || v === "en" || v === "ru") return v;
  } catch { /* ignore */ }
  return "uz";
}

let current: Lang = initialLang();
export function getLang(): Lang { return current; }
export function setLang(lang: Lang): void {
  current = lang;
  try { localStorage.setItem("dh_lang", lang); } catch { /* ignore */ }
  document.documentElement.lang = lang;
  window.dispatchEvent(new Event("dh:lang"));
}

const D = {
  // nav
  nav_how: { uz: "Qanday ishlaydi", en: "How it Works", ru: "Как это работает" },
  nav_security: { uz: "Xavfsizlik & Sandbox", en: "Security & Sandbox", ru: "Безопасность и песочница" },
  nav_pricing: { uz: "Narxlar", en: "Pricing", ru: "Цены" },
  nav_live: { uz: "Jonli demo", en: "Live Demo", ru: "Живое демо" },
  nav_signin: { uz: "Kirish", en: "Sign In", ru: "Войти" },
  nav_getkey: { uz: "Kalit olish", en: "Get Audit Key", ru: "Получить ключ" },
  nav_docs: { uz: "SDK hujjatlari", en: "SDK Documentation", ru: "Документация SDK" },
  // hero
  hero_badge: { uz: "AI-quvvatli IAST & Pentest agenti", en: "AI-Powered IAST & Pentest Agent", ru: "AI-агент IAST и пентеста" },
  hero_title1: { uz: "Ilovangizni AI bilan xakerlardan oldin", en: "Break your app with AI", ru: "Взломайте своё приложение с ИИ" },
  hero_title2: { uz: "buzing.", en: "before hackers do.", ru: "раньше хакеров." },
  hero_sub: { uz: "Backendga bir martalik kalit bilan 2 qatorlik SDK qo‘shing. AI agent yashirin endpointlarni topadi, autentifikatsiyani sinaydi va tayyor tuzatish kodlarini beradi — keyin o‘zini yo‘q qiladi.", en: "Drop a 2-line SDK into your backend with a one-time API key. Our AI agent maps hidden endpoints, stress-tests authentication, and delivers copy-paste code patches — then self-destructs.", ru: "Добавьте 2-строчный SDK в бэкенд с одноразовым ключом. ИИ-агент находит скрытые эндпоинты, тестирует аутентификацию и выдаёт готовые патчи — затем самоудаляется." },
  hero_cta1: { uz: "Bir martalik auditni boshlash", en: "Start One-Time Audit", ru: "Начать аудит" },
  hero_cta2: { uz: "So‘nggi hisobotni ko‘rish", en: "View Latest Real Report", ru: "Последний отчёт" },
  hero_note: { uz: "$19 bir martalik · obuna yo‘q · kalit skandan keyin yonadi · backend :4000", en: "$19 one-time · no subscription · key burns after scan · backend on :4000", ru: "$19 одноразово · без подписки · ключ сгорает после скана" },
  stat1: { uz: "chuqur probe tekshiruvlari", en: "deep probe checks", ru: "глубоких проверок" },
  stat2: { uz: "login urinishlari / probe", en: "login attempts / probe", ru: "попыток входа / проба" },
  stat3: { uz: "SDK handshake", en: "SDK handshake after boot", ru: "рукопожатие SDK" },
  stat4: { uz: "kalitlar ishlatilgach yonadi", en: "keys burned after use", ru: "ключей сгорает после использования" },
  trusted_by: { uz: "ISHONCH BILDIRGAN JAMOALAR", en: "TRUSTED BY TEAMS AT", ru: "НАМ ДОВЕРЯЮТ" },
  // video section
  video_eyebrow: { uz: "Ishlashini ko‘ring", en: "Watch it work", ru: "Смотрите в действии" },
  video_title: { uz: "Ro‘yxatdan AI hisobotigacha — 40 soniyada", en: "From sign-up to AI security report in 40 seconds", ru: "От регистрации до ИИ-отчёта за 40 секунд" },
  video_sub: { uz: "Haqiqiy yozuv: ro‘yxatdan o‘tish (bepul trial kalit), kalit yaratish, jonli skan va tayyor patchlar bilan AI hisobot.", en: "Real recording, no staging tricks: register (free trial key included), generate a one-time key, run a live scan against a deliberately vulnerable app, and open the AI report with copy-paste patches.", ru: "Настоящая запись: регистрация (бесплатный пробный ключ), создание ключа, живой скан и ИИ-отчёт с готовыми патчами." },
  vstep1t: { uz: "1 · Ro‘yxat", en: "1 · Register", ru: "1 · Регистрация" },
  vstep1d: { uz: "Bepul trial kalit avtomatik beriladi", en: "Free trial key is issued automatically", ru: "Пробный ключ выдаётся автоматически" },
  vstep2t: { uz: "2 · Kalit + skan", en: "2 · Generate + scan", ru: "2 · Ключ + скан" },
  vstep2d: { uz: "Bir martalik kalit → jonli probe’lar", en: "One-time key → live probes in seconds", ru: "Одноразовый ключ → живые пробы" },
  vstep3t: { uz: "3 · AI hisobot", en: "3 · AI report", ru: "3 · ИИ-отчёт" },
  vstep3d: { uz: "Dalillar, patchlar, kalit yonadi", en: "Evidence, patches, key burns itself", ru: "Доказательства, патчи, ключ сгорает" },
  // sections
  how_eyebrow: { uz: "Qanday ishlaydi", en: "How it works", ru: "Как это работает" },
  how_title: { uz: "Bir martalik audit qanday ishlaydi", en: "How One-Time Audit Works", ru: "Как работает одноразовый аудит" },
  how_sub: { uz: "Doimiy kirish yo‘q. Uzoq shartnoma yo‘q. Bitta kalit, bitta skan, bitta yongan token — va jamoangiz darhol ishlata oladigan hisobot.", en: "No permanent access. No long contracts. One key, one scan, one burned token — and a report your engineers can ship from.", ru: "Без постоянного доступа. Без долгих контрактов. Один ключ, один скан, один сожжённый токен — и отчёт, готовый к работе." },
  step1_title: { uz: "Bir martalik kalit yarating", en: "Generate One-Time Key", ru: "Создать одноразовый ключ" },
  step1_body: { uz: "POST /api/keys/generate kriptografik xavfsiz dh_once_ kalit yaratadi (status READY) — SQLite’da saqlanadi, bitta ishlatish uchun.", en: "POST /api/keys/generate mints a cryptographically secure dh_once_ key with status READY — stored in SQLite, single-use by design.", ru: "POST /api/keys/generate создаёт криптографически стойкий ключ dh_once_ (статус READY) — хранится в SQLite, одноразовый." },
  step2_title: { uz: "2 qatorlik SDK ulang", en: "Attach 2-Line SDK", ru: "Подключить SDK (2 строки)" },
  step2_body: { uz: "debugHunterMiddleware jonli ilovangizdagi har bir Express route’ni xaritaga tushiradi va 2 soniyada handshake qiladi. Backend keyin real HTTP endpointlarni tekshiradi.", en: "debugHunterMiddleware maps every Express route from your live app and handshakes 2 seconds after boot. The backend then probes your real HTTP endpoints.", ru: "debugHunterMiddleware картирует каждый маршрут Express в вашем приложении и выполняет handshake через 2 секунды. Затем бэкенд проверяет реальные HTTP-эндпоинты." },
  step3_title: { uz: "AI patchlar oling va kalit yonsin", en: "Get AI Patches & Auto-Expire", ru: "Получить патчи и сжечь ключ" },
  step3_body: { uz: "Gemini haqiqiy probe dalillarini tahlil qilib, productionga tayyor patchlar yozadi. Hisobot SQLite’ga saqlanadi va kalit darhol EXPIRED bo‘lib yonadi.", en: "Gemini analyses the real probe evidence and writes production-ready patches. The report saves to SQLite and the key is instantly burned to EXPIRED.", ru: "Gemini анализирует доказательства проб и пишет готовые к продакшну патчи. Отчёт сохраняется в SQLite, а ключ мгновенно сгорает до EXPIRED." },
  sec_eyebrow: { uz: "Xavfsizlik & Sandbox", en: "Security & Sandbox", ru: "Безопасность и песочница" },
  sec_title: { uz: "Xatolarga agressiv. Ilovangizga ehtiyotkor.", en: "Aggressive on bugs. Gentle on your app.", ru: "Агрессивен к багам. Бережна к вашему приложению." },
  price_eyebrow: { uz: "Narxlar", en: "Pricing", ru: "Цены" },
  price_title: { uz: "Skan uchun to‘lov. Obuna tuzog‘i yo‘q.", en: "Pay-per-scan. No subscription traps.", ru: "Оплата за скан. Без подписки." },
  price_sub: { uz: "Audit kerak bo‘lganda bitta kalit sotib oling — ishga tushirishdan oldin, refaktorinqdan keyin yoki CI’da. Kalitlar dashboard’da yaratiladi va skandan keyin yonadi.", en: "Buy one audit when you need it — before launch, after a refactor, or in CI. Keys are minted in the dashboard and burn after a single scan.", ru: "Покупайте аудит, когда нужно — перед запуском, после рефакторинга или в CI. Ключи создаются в дашборде и сгорают после скана." },
  footer_desc: { uz: "Ishlab chiquvchilar uchun AI-quvvatli IAST va avtomatik pentest.", en: "AI-powered IAST & automated pentesting for developers who ship.", ru: "ИИ-IAST и автопентест для разработчиков." },
  footer_product: { uz: "Mahsulot", en: "Product", ru: "Продукт" },
  footer_devs: { uz: "Dasturchilar", en: "Developers", ru: "Разработчикам" },
  footer_company: { uz: "Kompaniya", en: "Company", ru: "Компания" },
  // auth
  auth_signin_title: { uz: "DebugHunter’ga kiring", en: "Sign in to DebugHunter", ru: "Вход в DebugHunter" },
  auth_register_title: { uz: "Hisob yarating", en: "Create your account", ru: "Создать аккаунт" },
  auth_sub: { uz: "Kalitlaringiz va hisobotlaringiz faqat sizga ko‘rinadi.", en: "Your keys and reports are private to your account.", ru: "Ваши ключи и отчёты видны только вам." },
  auth_tab_login: { uz: "Kirish", en: "Sign In", ru: "Вход" },
  auth_tab_register: { uz: "Ro‘yxatdan o‘tish", en: "Register", ru: "Регистрация" },
  auth_name: { uz: "ISM", en: "NAME", ru: "ИМЯ" },
  auth_email: { uz: "EMAIL", en: "EMAIL", ru: "EMAIL" },
  auth_password: { uz: "PAROL", en: "PASSWORD", ru: "ПАРОЛЬ" },
  auth_password_hint: { uz: "(kamida 8 belgi)", en: "(min. 8 characters)", ru: "(минимум 8 символов)" },
  auth_terms: { uz: "Men ushbu tekshiruvni faqat o‘zimga tegishli yoki rasmiy ruxsat berilgan tizimda o‘tkazayotganimni tasdiqlayman, Foydalanish shartlari va Maxfiylik siyosatini qabul qilaman.", en: "I confirm I will only run security tests on systems I own or have explicit written permission to test, and I accept the Terms of Service & Privacy Policy.", ru: "Подтверждаю, что буду тестировать только свои системы или системы с письменным разрешением, и принимаю Условия использования и Политику конфиденциальности." },
  auth_submit_login: { uz: "Kirish", en: "Sign In", ru: "Войти" },
  auth_submit_register: { uz: "Hisob yaratish", en: "Create Account", ru: "Создать аккаунт" },
  auth_or_email: { uz: "YOKI EMAIL BILAN", en: "OR WITH EMAIL", ru: "ИЛИ ПО EMAIL" },
  auth_oauth_soon: { uz: "OAuth tugmalari tez orada — hozircha email/parol bilan kiring (bepul trial kalit avtomatik beriladi).", en: "OAuth buttons coming soon — sign in with email for now (a free trial key is issued automatically).", ru: "Кнопки OAuth скоро появятся — пока войдите по email (пробный ключ выдаётся автоматически)." },
  auth_back: { uz: "← Bosh sahifaga qaytish", en: "← Back to landing page", ru: "← На главную" },
  // dashboard
  dash_overview: { uz: "Umumiy & Yangi skan", en: "Overview & New Scan", ru: "Обзор и новый скан" },
  dash_history: { uz: "Auditlar tarixi", en: "Audit History", ru: "История аудитов" },
  dash_billing: { uz: "Billing / Kalitlar", en: "Billing / Keys", ru: "Биллинг / Ключи" },
  dash_docs: { uz: "SDK hujjatlari", en: "SDK Documentation", ru: "Документация SDK" },
  dash_title: { uz: "Dasturchi paneli", en: "Developer Dashboard", ru: "Панель разработчика" },
  dash_sub: { uz: "Haqiqiy bir martalik kalit yarating, SDK’ni ilovangizga ulang (yoki demo’ni yurgizing) va jonli HTTP probe’larni kuzating.", en: "Mint a real one-time key, attach the SDK to your app (or run the demo target), and watch live HTTP probes hit it.", ru: "Создайте настоящий одноразовый ключ, подключите SDK к приложению (или запустите демо) и наблюдайте живые пробы." },
  dash_new_title: { uz: "Yangi xavfsizlik auditini boshlash", en: "Start New Security Audit", ru: "Начать новый аудит безопасности" },
  dash_project: { uz: "LOYIHA NOMI", en: "PROJECT NAME", ru: "НАЗВАНИЕ ПРОЕКТА" },
  dash_framework: { uz: "FREYMVORK", en: "FRAMEWORK", ru: "ФРЕЙМВОРК" },
  dash_generate: { uz: "Bir martalik API kalit yaratish", en: "Generate One-Time API Key", ru: "Сгенерировать ключ" },
  dash_run_demo: { uz: "Demo ilovada haqiqiy skan yurgizish", en: "Run Real Scan on Demo App", ru: "Запустить скан на демо-приложении" },
  dash_monitor: { uz: "Jonli skan monitori", en: "Live Scan Monitor", ru: "Монитор живого скана" },
  dash_history_title: { uz: "Auditlar tarixi", en: "Audit History", ru: "История аудитов" },
  dash_back_site: { uz: "← Saytga qaytish", en: "← Back to landing page", ru: "← На сайт" },
  dash_passive_title: { uz: "Passiv sarlavha auditi — istalgan public URL", en: "Passive header audit — any public URL", ru: "Пассивный аудит заголовков — любой публичный URL" },
  dash_passive_btn: { uz: "Passiv audit", en: "Passive Audit", ru: "Пассивный аудит" },
  dash_external_title: { uz: "External DAST skan — joylashtirilgan URL", en: "External DAST scan — deployed URL", ru: "Внешний DAST-скан — размещённый URL" },
  dash_external_btn: { uz: "External DAST yurgizish", en: "Run External DAST", ru: "Запустить внешний DAST" },
  ready_left: { uz: "tayyor", en: "ready", ru: "готовы" },
  // report
  rep_back: { uz: "← Dashboardga qaytish", en: "← Back to Dashboard", ru: "← В дашборд" },
  rep_export: { uz: "PDF yuklash", en: "Export PDF", ru: "Экспорт PDF" },
  rep_verify: { uz: "Qayta tekshirish / Verify Fix", en: "Re-Scan / Verify Fix", ru: "Повторная проверка / Verify Fix" },
  rep_verify_running: { uz: "Verify ketmoqda…", en: "Verify Running…", ru: "Проверка идёт…" },
  rep_pr: { uz: "Fix PR yaratish", en: "Create Fix PR", ru: "Создать Fix PR" },
  rep_copylink: { uz: "Hisobot havolasini nusxalash", en: "Copy Report Link", ru: "Копировать ссылку отчёта" },
  rep_badge_label: { uz: "ISHONCH NISHONI (jonli ball)", en: "TRUST BADGE (live score)", ru: "ЗНАК ДОВЕРИЯ (живой балл)" },
  rep_copy_badge: { uz: "Badge markdown’ni nusxalash", en: "Copy badge markdown", ru: "Копировать markdown бейджа" },
  rep_explorer: { uz: "Zaifliklar tadqiqotchisi", en: "Vulnerability Explorer", ru: "Исследователь уязвимостей" },
  rep_summary: { uz: "AI ijrochi xulosasi", en: "AI Executive Summary", ru: "ИИ — исполнительное резюме" },
  rep_chain: { uz: "Taxminiy hujum zanjiri", en: "Probable Attack Chain", ru: "Вероятная цепочка атаки" },
  rep_fix_order: { uz: "Shu tartibda tuzating", en: "Fix in this order", ru: "Исправлять в этом порядке" },
  rep_attack: { uz: "AI qanday buzdi — haqiqiy probe dalillari", en: "How AI Broke In — Real Probe Evidence", ru: "Как ИИ взломал — доказательства проб" },
  rep_impact: { uz: "Biznes ta’siri", en: "Business Impact", ru: "Бизнес-влияние" },
  rep_fix: { uz: "AI tavsiya qilgan tuzatish", en: "AI Recommended Fix", ru: "Рекомендуемое исправление ИИ" },
  rep_patched: { uz: "AI tuzatgan kod", en: "AI Patched Code", ru: "Исправленный ИИ код" },
  rep_vulncode: { uz: "Zaif kod", en: "Vulnerable Code", ru: "Уязвимый код" },
  rep_copyfix: { uz: "Patchni nusxalash", en: "Copy Fix", ru: "Копировать патч" },
  rep_markfixed: { uz: "Tuzatildi deb belgilash", en: "Mark as Fixed", ru: "Отметить исправленным" },
  rep_marked: { uz: "Tuzatildi deb belgilangan", en: "Marked Fixed", ru: "Отмечено исправленным" },
  rep_passed: { uz: "O‘tgan tekshiruvlar", en: "Passed Checks", ru: "Пройденные проверки" },
  rep_rerun: { uz: "Yangi kalit bilan qayta skan qilish", en: "Run Another Real Scan", ru: "Новый скан с новым ключом" },
  m_critical: { uz: "CRITICAL", en: "Critical", ru: "Критические" },
  m_high: { uz: "HIGH", en: "High", ru: "Высокие" },
  m_medium: { uz: "MEDIUM", en: "Medium", ru: "Средние" },
  m_low: { uz: "LOW", en: "Low", ru: "Низкие" },
  m_passed: { uz: "O‘tgan tekshiruvlar", en: "Passed Checks", ru: "Пройдено проверок" },
  // docs
  docs_eyebrow: { uz: "SDK hujjatlari", en: "SDK Documentation", ru: "Документация SDK" },
  docs_title: { uz: "Agentni 2 qatorda ulang.", en: "Attach the agent in two lines.", ru: "Подключите агент в две строки." },
  docs_sub: { uz: "Paketni o‘rnating, bir martalik kalitingizni yozing, ilovani ishga tushiring. Audit o‘zi boshlanadi — va kalit o‘zi yonib ketadi.", en: "Install the SDK, paste your one-time key, run your app. The audit starts itself — and the key destroys itself when it's done.", ru: "Установите SDK, вставьте одноразовый ключ, запустите приложение. Аудит начнётся сам — и ключ самоуничтожится по завершении." },
  docs_faq: { uz: "Tez-tez so‘raladigan savollar", en: "Frequently asked questions", ru: "Часто задаваемые вопросы" },
  docs_lifecycle: { uz: "Bir martalik kalit hayotiy sikli (serverda majburiy)", en: "One-time key lifecycle (server-enforced)", ru: "Жизненный цикл одноразового ключа (на сервере)" },
} as const;

export type DictKey = keyof typeof D;

export function t(key: DictKey): string {
  return D[key][current] ?? D[key].en;
}
