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
  hero_cta_scan: { uz: "Bepul skan boshlash", en: "Start Free Scan", ru: "Начать бесплатный скан" },
  hero_cta_how: { uz: "Qanday ishlaydi?", en: "How it Works?", ru: "Как это работает?" },
  hero_note: { uz: "$19 bir martalik · obuna yo‘q · kalit skandan keyin yonadi", en: "$19 one-time · no subscription · key burns after scan", ru: "$19 одноразово · без подписки · ключ сгорает после скана" },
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
  step1_title: { uz: "Kalit oling", en: "Get Your Key", ru: "Получить ключ" },
  step1_body: { uz: "Bepul dh_once_ kalitingizni oling va uni backendga ulang.", en: "Get your free dh_once_ key and attach it to your backend.", ru: "Получите бесплатный ключ dh_once_ и подключите его к бэкенду." },
  step2_title: { uz: "2 qator kod qo‘shing", en: "Add 2 Lines of Code", ru: "Добавьте 2 строки кода" },
  step2_body: { uz: "debugHunterMiddleware ni Express ilovangizga ulang — u 2 soniyada ulangan.", en: "Attach debugHunterMiddleware to your Express app — it connects in 2 seconds.", ru: "Подключите debugHunterMiddleware к своему Express-приложению — подключение займёт 2 секунды." },
  step3_title: { uz: "Xatolar va patchni oling", en: "Get Bugs & Ready Patch", ru: "Найдите баги и получите патч" },
  step3_body: { uz: "AI xatolarni aniqlaydi va tayyor patch beradi. Kalit skandan keyin yonadi.", en: "AI finds bugs and delivers a copy-paste patch. The key burns after the scan.", ru: "ИИ находит баги и выдаёт готовый патч. Ключ сгорает после скана." },
  sec_eyebrow: { uz: "Xavfsizlik & Sandbox", en: "Security & Sandbox", ru: "Безопасность и песочница" },
  sec_title: { uz: "Xatolarga agressiv. Ilovangizga ehtiyotkor.", en: "Aggressive on bugs. Gentle on your app.", ru: "Агрессивен к багам. Бережна к вашему приложению." },
  price_eyebrow: { uz: "Narxlar", en: "Pricing", ru: "Цены" },
  price_title: { uz: "Skan uchun to‘lov. Obuna tuzog‘i yo‘q.", en: "Pay-per-scan. No subscription traps.", ru: "Оплата за скан. Без подписки." },
  price_sub: { uz: "Audit kerak bo‘lganda bitta kalit sotib oling — ishga tushirishdan oldin, refaktorinqdan keyin yoki CI’da. Kalitlar dashboard’da yaratiladi va skandan keyin yonadi.", en: "Buy one audit when you need it — before launch, after a refactor, or in CI. Keys are minted in the dashboard and burn after a single scan.", ru: "Покупайте аудит, когда нужно — перед запуском, после рефакторинга или в CI. Ключи создаются в дашборде и сгорают после скана." },
  sec_card1_title: { uz: "Runtime-only — zero source upload", en: "Runtime-only — zero source upload", ru: "Только runtime — без загрузки исходного кода" },
  sec_card1_body: { uz: "SDK o‘z o‘rni processesida kanalda kurslab ketadi va faqat route table va baseUrl yuboradi. Kod bazasi, .env fayllari va database dump‘lar hech-kadam serverga yuborilmaydi.", en: "The SDK observes live route behavior in-process and sends only the route table + your baseUrl. No codebase, no .env, no database dumps are ever sent to our servers.", ru: "SDK наблюдает за поведением маршрутов в-process и отправляет только таблицу маршрутов + ваш baseUrl. Никакой кодбаз, no .env, ни дампы баз данных когда-либо не отправляются на наши сервера." },
  sec_card2_title: { uz: "Isolated sandbox by design", en: "Isolated sandbox by design", ru: "Изолированная песочница по дизайну" },
  sec_card2_body: { uz: "Probes HTTP so‘rovlari nolaning belgisiz ma’lumotlar va xato-trigger payload’lar — faqat tartibiy o‘qish effectlari. Ishga tushirishdah staging yoki 4001+ portdagi biriktirilgan demo ilovasidan keyinchiligina sinab ko‘ring.", en: "Exploit probes are HTTP requests with invalid credentials and error-triggering payloads — verified read-only effects. Run it against staging or the bundled demo app on port 4001+.", ru: "Эксплойт-проосы — это HTTP-запросы с неверными учетными данными иpayloads, вызывающими ошибки. Подтвержденные только для чтения эффекты. Запустите его против staging или встроенного демо-приложения на порту 4001+." },
  sec_card3_title: { uz: "Keys that self-destruct", en: "Keys that self-destruct", ru: "Ключи самоуничтожаются" },
  sec_card3_body: { uz: "Bir martalik kalit server-side tasdiqlanadi, skaning o‘rinda SCANNING ga cheklanadi va hisobot sealing yondan keyin EXPIRED ga yonadi. Qayta ishlash herhangiqachon 403 ga olib keladi. Keyyondan keyin narsa yo‘qotkazilishi kerak emas.", en: "The one-time key is validated server-side, locked to SCANNING during the run, and burned to EXPIRED the instant the report seals. Reuse attempts get a permanent 403.", ru: "Однократный ключ подтверждается на сервере, привязывается к SCANNING во время выполнения и сгорает в EXPIRED сразу после сохранения отчета. Повторные попытки использования навсегда получают 403." },
  footer_desc: { uz: "Ishlab chiquvchilar uchun AI-quvvatli IAST va avtomatik pentest.", en: "AI-powered IAST & automated pentesting for developers who ship.", ru: "ИИ-IAST и автопентест для разработчиков." },
  footer_product: { uz: "Mahsulot", en: "Product", ru: "Продукт" },
  footer_devs: { uz: "Dasturchilar", en: "Developers", ru: "Разработчикам" },
  footer_company: { uz: "Kompaniya", en: "Company", ru: "Компания" },
  footer_copyright: { uz: "© 2026 DebugHunter AI", en: "© 2026 DebugHunter AI", ru: "© 2026 DebugHunter AI" },
  footer_rights: { uz: "Barcha huquqlar himoyalangan", en: "All rights reserved", ru: "Все права защищены" },
  footer_latest_report: { uz: "So‘nggi hisobot", en: "Latest Report", ru: "Последний отчёт" },
  footer_about: { uz: "Biz haqimizda", en: "About", ru: "О компании" },
  footer_responsible_disclosure: { uz: "Mas’uliyat bilan e’lon", en: "Responsible Disclosure", ru: "Ответственное раскрытие" },
  footer_privacy: { uz: "Maxfiylik", en: "Privacy", ru: "Конфиденциальность" },
  copy_copied: { uz: "Nusxalandi", en: "Copied to clipboard", ru: "Скопировано" },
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
