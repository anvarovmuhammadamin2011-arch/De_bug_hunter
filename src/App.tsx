import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight, BookOpen, Bug, Check, ChevronDown, CircleCheck, Code, Copy, CreditCard, Download, EyeOff,
  FileText, Flame, FlaskConical, Gauge, History, KeyRound, LayoutDashboard, ListChecks, Lock,
  LoaderCircle, Menu, Play, Radar, RotateCcw, Shield, ShieldAlert, ShieldCheck, Sparkles,
  Terminal, Trash2, TriangleAlert, X, Zap, LogOut, Globe, GitPullRequest, Star, ExternalLink, ScanSearch,
} from "lucide-react";
import { CAPABILITY_TESTS, DOC_TABS, severityStyles } from "./data";
import { CodeBlock, CopyBtn, DiffBlock, Logo, ScoreGauge, SectionHeading, StatusPill, Toast, copyText } from "./components";
import { api, formatDate, getToken, setToken, type GeneratedKey, type GithubRepo, type KeyListItem, type ScanStatus, type Severity } from "./api";
import { getLang, setLang, t, type DictKey, type Lang } from "./i18n";
import { UrlScanner } from "./UrlScanner";

/* ------------------------------ routing ------------------------------ */
type Route = { name: "landing" | "dashboard" | "report" | "docs" | "auth"; id?: string; authMode?: "login" | "register" };
function parseRoute(): Route {
  const p = window.location.pathname;
  if (p.startsWith("/dashboard")) return { name: "dashboard" };
  if (p.startsWith("/register")) return { name: "auth", authMode: "register" };
  if (p.startsWith("/login")) return { name: "auth", authMode: "login" };
  if (p.startsWith("/docs")) return { name: "docs" };
  const m = p.match(/^\/report\/(.+)$/);
  if (m) return { name: "report", id: decodeURIComponent(m[1]) };
  return { name: "landing" };
}

/* ------------------------------ top nav ------------------------------ */
function TopNav({ go, goAnchor, user, onLogout }: { go: (p: string) => void; goAnchor: (id: string) => void; toast: (m: string) => void; user?: { email: string } | null; onLogout?: () => void }) {
  const [open, setOpen] = useState(false);
  const [langUi, setLangUi] = useState<Lang>(() => getLang());
  useEffect(() => {
    const onLang = () => setLangUi(getLang());
    window.addEventListener("dh:lang", onLang);
    return () => window.removeEventListener("dh:lang", onLang);
  }, []);
  const linkCls = "text-sm font-medium text-[#475569] hover:text-[#0F172A] transition-colors";
  const goAndClose = (fn: () => void) => () => { fn(); setOpen(false); };
  return (
    <header className="sticky top-0 z-50 bg-white/90 backdrop-blur border-b border-[#E2E8F0] no-print">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-[64px] flex items-center justify-between gap-4">
        <Logo onClick={() => go("/")} />
        <nav className="hidden lg:flex items-center gap-8">
          <button className={linkCls} onClick={() => goAnchor("how")}>{t('nav_how')}</button>
          <button className={linkCls} onClick={() => goAnchor("security")}>{t('nav_security')}</button>
          <button className={linkCls} onClick={() => goAnchor("pricing")}>{t('nav_pricing')}</button>
          <button className={linkCls} onClick={() => go("/dashboard")}>{t('nav_live')}</button>
        </nav>
        <div className="flex items-center gap-2.5">
          <div className="hidden sm:flex items-center rounded-lg border border-[#E2E8F0] overflow-hidden" role="group" aria-label="Language / Til / Язык">
            {(["uz", "en", "ru"] as const).map((l) => (
              <button key={l} onClick={() => setLang(l)} aria-pressed={langUi === l} className={`px-2 py-1.5 text-[11px] font-bold transition-colors ${langUi === l ? "bg-[#2563EB] text-white" : "text-[#475569] hover:bg-[#F8FAFC]"}`}>{l.toUpperCase()}</button>
            ))}
          </div>
          {user ? (
            <>
              <span className="hidden md:inline-flex max-w-[170px] truncate text-xs font-semibold text-[#475569] bg-[#F8FAFC] border border-[#E2E8F0] px-2.5 py-1.5 rounded-lg" title={user.email}>{user.email}</span>
              <button onClick={onLogout} className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#475569] hover:text-red-600 px-2.5 py-2 rounded-lg transition-colors" aria-label="Sign out"><LogOut size={16} /></button>
            </>
          ) : (
            <button onClick={() => go("/login")} className="hidden sm:inline-flex text-sm font-semibold text-[#0F172A] px-3.5 py-2 rounded-lg hover:bg-[#F8FAFC] border border-transparent hover:border-[#E2E8F0] transition-colors">{t('nav_signin')}</button>
          )}
          <button onClick={() => go(user ? "/dashboard" : "/login")} className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs sm:text-sm font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] px-3 sm:px-4 py-2.5 rounded-lg transition-colors">
            <KeyRound size={15} className="shrink-0" /> {t('nav_getkey')}
          </button>
          <button className="lg:hidden p-2 text-[#475569]" onClick={() => setOpen(!open)} aria-label="Menu">{open ? <X size={20} /> : <Menu size={20} />}</button>
        </div>
      </div>
      {open && (
        <div className="lg:hidden border-t border-[#E2E8F0] px-4 py-3 flex flex-col gap-1 bg-white">
          <button className="text-left px-3 py-2.5 rounded-lg text-sm font-medium hover:bg-[#F8FAFC]" onClick={goAndClose(() => goAnchor("how"))}>{t('nav_how')}</button>
          <button className="text-left px-3 py-2.5 rounded-lg text-sm font-medium hover:bg-[#F8FAFC]" onClick={goAndClose(() => goAnchor("security"))}>{t('nav_security')}</button>
          <button className="text-left px-3 py-2.5 rounded-lg text-sm font-medium hover:bg-[#F8FAFC]" onClick={goAndClose(() => goAnchor("pricing"))}>{t('nav_pricing')}</button>
          <button className="text-left px-3 py-2.5 rounded-lg text-sm font-medium hover:bg-[#F8FAFC]" onClick={goAndClose(() => go("/dashboard"))}>{t('nav_live')}</button>
          <button className="text-left px-3 py-2.5 rounded-lg text-sm font-medium hover:bg-[#F8FAFC]" onClick={goAndClose(() => go("/docs"))}>{t('nav_docs')}</button>
        </div>
      )}
    </header>
  );
}

/* ------------------------------ landing ------------------------------ */
const PLANS = [
  {
    name: "Starter Scan", price: 19, unit: "one-time", tag: null as string | null,
    features: ["1 full audit key", "Up to 25 API endpoints", "Auth & rate-limit tests", "AI patch report"], cta: "Start with Starter",
  },
  {
    name: "Pro Deep Audit", price: 49, unit: "one-time", tag: "Most popular",
    features: ["1 full audit key", "Unlimited endpoints", "Deep SQLi / XSS / IDOR simulation", "Priority Gemini AI code fixer", "PDF export"], cta: "Start Deep Audit",
  },
  {
    name: "Team Pack", price: 149, unit: "5 scans", tag: null as string | null,
    features: ["5 one-time keys", "CI/CD webhook support", "Shareable executive reports", "Priority scan queue"], cta: "Get Team Pack",
  },
];

const CHECKOUT_URLS: Record<string, string | undefined> = {
  "Starter Scan": import.meta.env.VITE_CHECKOUT_STARTER_URL as string | undefined,
  "Pro Deep Audit": import.meta.env.VITE_CHECKOUT_PRO_URL as string | undefined,
  "Team Pack": import.meta.env.VITE_CHECKOUT_TEAM_URL as string | undefined,
};

function checkoutLink(base: string, user: { id?: string; email: string } | null | undefined): string {
  const u = new URL(base);
  if (user?.id) u.searchParams.set("checkout[custom][user_id]", user.id);
  if (user?.email) u.searchParams.set("checkout[email]", user.email);
  return u.toString();
}

function Landing({ go, goAnchor, toast, onSampleReport, user, onLogout }: { go: (p: string) => void; goAnchor: (id: string) => void; toast: (m: string) => void; onSampleReport: () => void; user?: { id?: string; email: string } | null; onLogout?: () => void }) {
  const [ti, setTi] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTi((v) => (v + 1) % CAPABILITY_TESTS.length), 3400);
    return () => clearInterval(t);
  }, []);
  const test = CAPABILITY_TESTS[ti];

  const SDK_CODE = `import express from "express";
import { debugHunterMiddleware } from "@debughunter/agent";

const app = express();
app.use(debugHunterMiddleware({
  apiKey: "dh_once_…",
  serverUrl: "http://127.0.0.1:4000",
}));`;

  return (
    <div className="bg-white text-[#0F172A]">
      <TopNav go={go} goAnchor={goAnchor} toast={toast} user={user} onLogout={onLogout} />

      <section className="relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-b from-[#EFF6FF]/70 via-white to-white pointer-events-none" />
        <div className="absolute inset-0 opacity-[0.35] pointer-events-none" style={{ backgroundImage: "radial-gradient(#CBD5E1 1px, transparent 1px)", backgroundSize: "26px 26px", maskImage: "linear-gradient(to bottom, black, transparent 65%)", WebkitMaskImage: "linear-gradient(to bottom, black, transparent 65%)" }} />
        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 pt-16 sm:pt-24 pb-16 text-center">
          <div className="inline-flex items-center gap-2 bg-white border border-[#BFDBFE] text-[#2563EB] text-xs font-bold tracking-wide px-3.5 py-1.5 rounded-full shadow-sm">
            <Sparkles size={13} /> {t('hero_badge')} <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 pulse-dot" />
          </div>
          <h1 className="mt-6 text-[42px] leading-[1.05] sm:text-6xl lg:text-[68px] font-extrabold tracking-tight max-w-3xl mx-auto">
            {t('hero_title1')}{" "}<span className="text-[#2563EB]">{t('hero_title2')}</span>
          </h1>
          <p className="mt-5 text-lg sm:text-xl leading-relaxed text-[#475569] max-w-2xl mx-auto">
            {t('hero_sub')}
          </p>
          <div className="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3">
            <button onClick={() => go("/dashboard")} className="w-full sm:w-auto inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-7 py-3.5 rounded-xl text-[15px] transition-colors">
              <Zap size={17} /> {t('hero_cta_scan')}
            </button>
            <button onClick={() => goAnchor("how")} className="w-full sm:w-auto inline-flex items-center justify-center gap-2 bg-white border border-[#E2E8F0] hover:border-slate-300 text-[#0F172A] font-semibold px-7 py-3.5 rounded-xl text-[15px] transition-colors">
              <Play size={17} className="text-[#2563EB]" /> {t('hero_cta_how')}
            </button>
          </div>
          <p className="mt-4 font-mono text-xs text-[#94A3B8]">{t('hero_note')}</p>

          <div id="demo" className="mt-14 max-w-5xl mx-auto text-left rounded-2xl border border-[#E2E8F0] bg-white overflow-hidden shadow-[0_24px_60px_-24px_rgba(15,23,42,0.18)]">
            <div className="flex items-center justify-between px-4 sm:px-5 py-3 border-b border-[#E2E8F0] bg-[#F8FAFC]">
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-[#FECACA]" /><span className="w-3 h-3 rounded-full bg-[#FDE68A]" /><span className="w-3 h-3 rounded-full bg-[#A7F3D0]" />
                <span className="ml-2 font-mono text-xs text-[#475569]">real SDK handshake</span>
              </div>
            </div>
            <div className="grid md:grid-cols-2">
              <div className="min-w-0 p-4 sm:p-5 border-b md:border-b-0 md:border-r border-[#E2E8F0]">
                <button onClick={() => copyText(SDK_CODE)} className="w-full sm:w-auto inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-4 py-2.5 rounded-lg text-sm transition-colors"><Copy size={16} /> Nusxalash</button>
                <CodeBlock title="server.ts — attach the real SDK" tone="light" code={SDK_CODE} right={
                  <CopyBtn text={SDK_CODE} label="Nusxalash" toast={toast} />
                } />
              </div>
              <div className="min-w-0 p-4 sm:p-5 flex flex-col">
                <div className="flex items-center gap-2 text-[11px] font-bold tracking-widest text-[#475569]">
                  <span className="w-2 h-2 rounded-full bg-red-500 pulse-dot" /> REAL PROBES THE ENGINE RUNS
                </div>
                <div key={test.id} className="fade-up mt-3 flex-1 rounded-xl border border-red-200 bg-red-50/50 p-4">
                  <div className="font-bold text-[#0F172A]">{test.label}</div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#475569]">{test.detail}</p>
                  <div className="mt-3 font-mono text-[12px] bg-white border border-red-100 rounded-lg px-3 py-2 text-[#334155] break-all">{test.example}</div>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 text-[11px] font-bold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-1 rounded-md"><ShieldCheck size={12} /> AI Patch Included</span>
                    <span className="font-mono text-[11px] text-[#94A3B8]">live HTTP · no placeholders</span>
                  </div>
                </div>
                <div className="mt-3 flex items-center justify-between">
                  <div className="flex gap-1.5">
                    {CAPABILITY_TESTS.map((c, i) => (
                      <button key={c.id} aria-label={c.label} onClick={() => setTi(i)} className={`h-1.5 rounded-full transition-all ${i === ti ? "w-7 bg-[#2563EB]" : "w-3 bg-slate-200 hover:bg-slate-300"}`} />
                    ))}
                  </div>
                  <button onClick={() => go("/dashboard")} className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#2563EB] hover:text-[#1D4ED8]">Run it live <ArrowRight size={15} /></button>
                </div>
              </div>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 border-t border-[#E2E8F0] divide-x divide-[#E2E8F0]">
              {[["10+", t('stat1')], ["15", t('stat2')], ["~2s", t('stat3')], ["100%", t('stat4')]].map(([n, l]) => (
                <div key={l} className="px-4 py-3.5 text-center"><div className="text-lg font-extrabold">{n}</div><div className="text-[11px] font-medium text-[#475569]">{l}</div></div>
              ))}
            </div>
          </div>

          <div className="mt-10 flex flex-wrap items-center justify-center gap-x-8 gap-y-2 text-sm font-semibold text-slate-400">
            <span className="font-mono text-xs tracking-widest">{t('trusted_by')}</span>
            <span>◆ Northwind</span><span>⬢ Helios Labs</span><span>● Framebase</span><span>▲ Kartik Financial</span><span>■ Loopwork</span>
          </div>
        </div>
      </section>

      {/* Tutorial video — real recorded walkthrough */}
      <section id="video" className="py-16 sm:py-20 border-t border-[#E2E8F0] scroll-mt-16">
        <div className="max-w-5xl mx-auto px-4 sm:px-6">
          <SectionHeading eyebrow={t('video_eyebrow')} title={t('video_title')} sub={t('video_sub')} />
          <div className="mt-10 rounded-2xl border border-[#E2E8F0] overflow-hidden bg-[#0B1220] shadow-[0_24px_60px_-24px_rgba(15,23,42,0.35)]">
            <video
              className="w-full aspect-video bg-black"
              controls
              preload="metadata"
              playsInline
              poster="/videos/poster.jpg"
              aria-label="DebugHunter AI — how it works (40 second real walkthrough)"
            >
              <source src="/videos/how-it-works.mp4" type="video/mp4" />
              Your browser does not support the video tag. The same flow is described step-by-step in the How it Works section below.
            </video>
          </div>
          <div className="mt-5 grid sm:grid-cols-3 gap-3 text-center text-sm">
            {[
              [t('vstep1t'), t('vstep1d')],
              [t('vstep2t'), t('vstep2d')],
              [t('vstep3t'), t('vstep3d')],
            ].map(([t, s]) => (
              <div key={t} className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-4 py-3">
                <div className="font-bold text-[#0F172A]">{t}</div>
                <div className="text-[#475569] mt-0.5">{s}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section id="how" className="py-20 sm:py-24 border-t border-[#E2E8F0] bg-[#F8FAFC] scroll-mt-16">
        <div className="max-w-7xl mx-auto px-4 sm:px-6">
          <SectionHeading eyebrow={t('how_eyebrow')} title={t('how_title')} sub={t('how_sub')} />
          <div className="mt-12 grid md:grid-cols-3 gap-5 relative">
            {[
              { icon: KeyRound, step: "Step 1", title: t('step1_title'), body: t('step1_body'), mono: "dh_once_9f8a1c2b7e…" },
              { icon: Code, step: "Step 2", title: t('step2_title'), body: t('step2_body'), mono: "debugHunterMiddleware(app) ✓" },
              { icon: Sparkles, step: "Step 3", title: t('step3_title'), body: t('step3_body'), mono: "report ready · key burned 🔥" },
            ].map((s, i) => (
              <div key={s.title} className="relative bg-white border border-[#E2E8F0] rounded-2xl p-6 hover:border-[#BFDBFE] transition-colors">
                <div className="flex items-center justify-between">
                  <span className="grid place-items-center w-11 h-11 rounded-xl bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]"><s.icon size={20} /></span>
                  <span className="font-mono text-xs font-bold text-slate-300">0{i + 1}</span>
                </div>
                <div className="mt-4 text-[11px] font-bold tracking-widest uppercase text-[#2563EB]">{s.step}</div>
                <h3 className="mt-1 text-lg font-bold">{s.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-[#475569]">{s.body}</p>
                <div className="mt-4 font-mono text-[11.5px] bg-[#0B1220] text-emerald-300 rounded-lg px-3 py-2 overflow-x-auto whitespace-nowrap">{s.mono}</div>
                {i < 2 && <ArrowRight className="hidden md:block absolute -right-[18px] top-1/2 -translate-y-1/2 text-slate-300 z-10" size={20} />}
              </div>
            ))}
          </div>
        </div>
      </section>

      <section id="security" className="py-20 sm:py-24 scroll-mt-16">
        <div className="max-w-7xl mx-auto px-4 sm:px-6">
          <SectionHeading eyebrow={t('sec_eyebrow')} title={t('sec_title')} sub="The agent attacks like a pentester, but it is fenced in like a test harness. Your production data never leaves your machine." />
          <div className="mt-12 grid md:grid-cols-3 gap-5">
            {[
              { icon: EyeOff, title: { t: "sec_card1_title" }, body: { t: "sec_card1_body" }, list: ["In-process middleware only", "Payloads are synthetic & canned", "No PII leaves your host"] },
              { icon: FlaskConical, title: { t: "sec_card2_title" }, body: { t: "sec_card2_body" }, list: ["Writes never carry valid credentials", "Probe budget capped per scan", "Full probe log in every report"] },
              { icon: Flame, title: { t: "sec_card3_title" }, body: { t: "sec_card3_body" }, list: ["Single-use, server-side burn", "Concurrent reuse rejected (403)", "Nothing to rotate afterwards"] },
            ].map((c) => (
              <div key={c.title.t} className="border border-[#E2E8F0] rounded-2xl p-6 bg-white hover:border-[#BFDBFE] transition-colors">
                <span className="grid place-items-center w-11 h-11 rounded-xl bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]"><c.icon size={20} /></span>
                <h3 className="mt-4 text-lg font-bold">{t(c.title.t as DictKey)}</h3>
                <p className="mt-2 text-sm leading-relaxed text-[#475569]">{t(c.body.t as DictKey)}</p>
                <ul className="mt-4 space-y-2">
                  {c.list.map((li) => (
                    <li key={li} className="flex items-start gap-2 text-sm text-[#0F172A] font-medium"><CircleCheck size={16} className="text-emerald-500 shrink-0 mt-0.5" />{li}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          <div className="mt-6 rounded-2xl bg-[#0B1220] text-slate-200 p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center gap-5 border border-[#1E293B]">
            <div className="flex items-center gap-3 shrink-0">
              <span className="grid place-items-center w-11 h-11 rounded-xl bg-white/5 border border-white/10 text-emerald-400"><Terminal size={20} /></span>
              <div><div className="font-bold text-white">Every probe is recorded</div><div className="text-sm text-slate-400">Replayable evidence, not vibes.</div></div>
            </div>
            <div className="font-mono text-[12px] leading-relaxed flex-1 overflow-x-auto thin-scroll-dark whitespace-pre text-slate-300">
              <span className="text-emerald-400">✓</span> handshake · <span className="text-emerald-400">✓</span> routes mapped · <span className="text-red-400">✕</span> 15 logins, no 429 · <span className="text-red-400">✕</span> admin 200 unauthenticated · <span className="text-emerald-400">✓</span> key burned
            </div>
            <button onClick={() => go("/docs")} className="shrink-0 inline-flex items-center gap-2 bg-white text-[#0F172A] font-semibold text-sm px-4 py-2.5 rounded-lg hover:bg-slate-100">Read the sandbox model <ArrowRight size={15} /></button>
          </div>
        </div>
      </section>

      <section id="pricing" className="py-20 sm:py-24 border-t border-[#E2E8F0] bg-[#F8FAFC] scroll-mt-16">
        <div className="max-w-6xl mx-auto px-4 sm:px-6">
          <SectionHeading eyebrow={t('price_eyebrow')} title={t('price_title')} sub="Buy one audit when you need it — before launch, after a refactor, or in CI. Keys are minted in the dashboard and burn after a single scan." />
          <div className="mt-12 grid md:grid-cols-3 gap-5 items-stretch">
            {PLANS.map((p) => (
              <div key={p.name} className={`relative flex flex-col rounded-2xl p-6 bg-white ${p.tag ? "border-2 border-[#2563EB] shadow-[0_20px_50px_-20px_rgba(37,99,235,0.35)]" : "border border-[#E2E8F0]"}`}>
                {p.tag && <span className="absolute -top-3 left-1/2 -translate-x-1/2 bg-[#2563EB] text-white text-[11px] font-bold tracking-wide px-3 py-1 rounded-full">{p.tag.toUpperCase()}</span>}
                <div className="text-sm font-bold">{p.name}</div>
                <div className="mt-3 flex items-baseline gap-1.5">
                  <span className="text-4xl font-extrabold tracking-tight">${p.price}</span>
                  <span className="text-sm text-[#475569] font-medium">/ {p.unit}</span>
                </div>
                <div className="mt-1 text-xs text-[#475569]">each scan mints one dh_once_ key · burns after use</div>
                <ul className="mt-5 space-y-2.5 flex-1">
                  {p.features.map((ft) => (
                    <li key={ft} className="flex items-start gap-2 text-sm"><CircleCheck size={16} className="text-emerald-500 shrink-0 mt-0.5" />{ft}</li>
                  ))}
                </ul>
                <button
                  onClick={() => {
                    const url = CHECKOUT_URLS[p.name];
                    if (url) {
                      if (!user) { go("/register"); toast("Create your account first — your user ID is attached to checkout"); return; }
                      window.open(checkoutLink(url, user), "_blank", "noopener");
                    } else { go("/dashboard"); toast(`${p.name} — mint your one-time key in the dashboard`); }
                  }}
                  className={`mt-6 w-full inline-flex items-center justify-center gap-2 font-semibold text-sm px-4 py-3 rounded-xl transition-colors ${p.tag ? "bg-[#2563EB] hover:bg-[#1D4ED8] text-white" : "bg-white border border-[#E2E8F0] hover:border-[#2563EB] hover:text-[#2563EB]"}`}
                >
                  {p.cta} <ArrowRight size={15} />
                </button>
              </div>
            ))}
          </div>
          <p className="mt-6 text-center text-sm text-[#475569]">In this self-hosted build, keys are minted locally by the backend ({api.base}) — no payment gate.</p>
        </div>
      </section>

      <section className="relative overflow-hidden bg-[#0F172A] text-white">
        <div className="absolute inset-0 opacity-20" style={{ backgroundImage: "radial-gradient(circle at 30% 20%, #2563EB, transparent 55%)" }} />
        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 py-20 text-center">
          <Shield size={36} className="mx-auto text-[#60A5FA]" />
          <h2 className="mt-4 text-3xl sm:text-4xl font-extrabold tracking-tight">Your next attacker is already scanning.<br className="hidden sm:block" /> Be the first to find it.</h2>
          <p className="mt-3 text-slate-400 max-w-xl mx-auto">One key. Real probes. A report with exact patches — then the key is gone forever.</p>
          <button onClick={() => go("/dashboard")} className="mt-7 inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-7 py-3.5 rounded-xl">Start One-Time Audit <ArrowRight size={16} /></button>
        </div>
        <div className="relative border-t border-white/10">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10 grid sm:grid-cols-4 gap-8 text-sm">
            <div>
              <Logo light onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })} />
              <p className="mt-3 text-slate-400 leading-relaxed">{t('footer_desc')}</p>
            </div>
            {[
              { h: t('footer_product'), links: [[t('nav_how'), "how"], [t('nav_security'), "security"], [t('nav_pricing'), "pricing"]] },
              { h: t('footer_devs'), links: [['Hujjatlar', 'docs-page'], [t('footer_latest_report'), 'report'], [t('nav_live'), 'demo-page']] },
              { h: t('footer_company'), links: [[t('footer_about'), "security"], [t('footer_responsible_disclosure'), "docs-page"], [t('footer_privacy'), "docs-page"]] },
            ].map((col) => (
              <div key={col.h}>
                <div className="font-bold text-white mb-3">{col.h}</div>
                <ul className="space-y-2.5">
                  {col.links.map(([label, target]) => (
                    <li key={label}>
                      <button className="text-slate-400 hover:text-white transition-colors" onClick={() => target === "docs-page" ? go("/docs") : target === "demo-page" ? go("/dashboard") : target === "report" ? onSampleReport() : goAnchor(target)}>
                        {label}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          <div className="border-t border-white/10 py-5 text-center text-xs text-slate-500 font-mono">{t('footer_copyright')} · {t('footer_rights')}</div>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------ auth view ------------------------------ */
function AuthView({ initialMode, go, onAuth }: { initialMode: "login" | "register"; go: (p: string) => void; onAuth: (u: { id: string; email: string; name: string | null }, token: string) => void }) {
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [trialKey, setTrialKey] = useState<{ key: string; keyMasked: string } | null>(null);
  const [oauthStatus, setOauthStatus] = useState<{ github: boolean; google: boolean } | null>(null);
  useEffect(() => {
    // Retry: on Render free tier the backend may be asleep/redeploying on first
    // hit — a single failed fetch must not permanently disable the OAuth buttons.
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = (attempt = 0) => {
      fetch(`${api.base}/api/auth/oauth/status`)
        .then((r) => r.json())
        .then((j) => { if (!cancelled) setOauthStatus({ github: Boolean(j.github), google: Boolean(j.google) }); })
        .catch(() => {
          if (cancelled) return;
          if (attempt < 5) timer = setTimeout(() => load(attempt + 1), 1500 * (attempt + 1));
          else setOauthStatus({ github: false, google: false });
        });
    };
    load();
    return () => { cancelled = true; if (timer) clearTimeout(timer); };
  }, []);
  const [pendingAuth, setPendingAuth] = useState<{ user: { id: string; email: string; name: string | null }; token: string } | null>(null);

  // OAuth callback landing: backend redirects back with ?token=… (&gh_token=…)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get("token");
    const ghToken = params.get("gh_token");
    const errParam = params.get("error");
    if (errParam) { setError(errParam); return; }
    if (!token) return;
    if (ghToken) { try { localStorage.setItem("dh_gh_token", ghToken); } catch { /* noop */ } }
    setToken(token);
    void api.me().then((r) => {
      if (r.user) onAuth(r.user, token);
      else setError("OAuth sign-in could not load your profile — please sign in with email.");
    }).catch(() => setError("OAuth sign-in failed — please try again."));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (mode === "register" && !acceptTerms) { setError("Please confirm the Terms checkbox to create an account"); return; }
    setBusy(true);
    try {
      const r = mode === "register"
        ? await api.register(email.trim(), password, name.trim() || null, acceptTerms)
        : await api.login(email.trim(), password);
      const tk = (r as { trialKey?: { key: string; keyMasked: string } }).trialKey;
      if (mode === "register" && tk) {
        setPendingAuth({ user: r.user, token: r.token });
        setTrialKey({ key: tk.key, keyMasked: tk.keyMasked });
        return;
      }
      onAuth(r.user, r.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally { setBusy(false); }
  };

  const switchMode = (m: "login" | "register") => { setMode(m); setError(null); window.history.pushState({}, "", m === "login" ? "/login" : "/register"); };

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex flex-col">
      <header className="bg-white border-b border-[#E2E8F0]"><div className="max-w-7xl mx-auto px-4 sm:px-6 h-[64px] flex items-center"><Logo onClick={() => go("/")} /></div></header>
      <main className="flex-1 grid place-items-center px-4 py-12">
        <div className="w-full max-w-md fade-up">
          <div className="text-center">
            <h1 className="text-2xl font-extrabold tracking-tight">{mode === "login" ? t('auth_signin_title') : t('auth_register_title')}</h1>
            <p className="mt-1.5 text-sm text-[#475569]">{t('auth_sub')}</p>
          </div>
          <div className="mt-6 bg-white border border-[#E2E8F0] rounded-2xl p-6">
            <div className="grid grid-cols-2 gap-1.5 p-1.5 bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl" role="tablist">
              {(["login", "register"] as const).map((m) => (
                <button key={m} role="tab" aria-selected={mode === m} onClick={() => switchMode(m)} className={`text-sm font-bold py-2 rounded-lg transition-colors ${mode === m ? "bg-white text-[#2563EB] border border-[#BFDBFE] shadow-sm" : "text-[#475569] border border-transparent"}`}>{m === "login" ? t('auth_tab_login') : t('auth_tab_register')}</button>
              ))}
            </div>
            <div className="mt-5 grid grid-cols-2 gap-2.5">
              {oauthStatus?.github ? (
                <a href={`${api.base}/api/auth/github`} className="inline-flex items-center justify-center gap-2 bg-[#0F172A] hover:bg-[#1E293B] text-white text-sm font-semibold px-4 py-3 rounded-xl transition-colors"><GitPullRequest size={16} /> Continue with GitHub</a>
              ) : (
                <span className="inline-flex items-center justify-center gap-2 bg-[#F8FAFC] border border-dashed border-[#CBD5E1] text-[#94A3B8] text-sm font-semibold px-4 py-3 rounded-xl cursor-not-allowed" title="GitHub OAuth tez orada — hozircha email bilan kiring"><GitPullRequest size={16} /> GitHub · tez orada</span>
              )}
              {oauthStatus?.google ? (
                <a href={`${api.base}/api/auth/google`} className="inline-flex items-center justify-center gap-2 bg-white border border-[#E2E8F0] hover:border-slate-300 text-[#0F172A] text-sm font-semibold px-4 py-3 rounded-xl transition-colors"><Globe size={16} className="text-[#2563EB]" /> Continue with Google</a>
              ) : (
                <span className="inline-flex items-center justify-center gap-2 bg-[#F8FAFC] border border-dashed border-[#CBD5E1] text-[#94A3B8] text-sm font-semibold px-4 py-3 rounded-xl cursor-not-allowed" title="Google OAuth tez orada — hozircha email bilan kiring"><Globe size={16} /> Google · tez orada</span>
              )}
            </div>
            {oauthStatus && !oauthStatus.github && !oauthStatus.google && (
              <p className="mt-2 text-center text-[11px] text-[#94A3B8]">{t('auth_oauth_soon')}</p>
            )}
            <div className="mt-4 flex items-center gap-3 text-[11px] font-bold tracking-widest text-[#94A3B8]"><span className="flex-1 h-px bg-[#E2E8F0]" />OR WITH EMAIL<span className="flex-1 h-px bg-[#E2E8F0]" /></div>
            <form onSubmit={submit} className="mt-4 space-y-4">
              {mode === "register" && (
                <label className="block">
                  <span className="text-xs font-bold tracking-wide">{t('auth_name')}</span>
                  <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Your name" className="mt-1.5 w-full text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
                </label>
              )}
              <label className="block">
                <span className="text-xs font-bold tracking-wide">{t('auth_email')}</span>
                <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" className="mt-1.5 w-full text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
              </label>
              <label className="block">
                <span className="text-xs font-bold tracking-wide">{t('auth_password')} {mode === "register" && <span className="font-normal text-[#94A3B8]">({t('auth_password_hint')})</span>}</span>
                <input type="password" required minLength={mode === "register" ? 8 : undefined} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" className="mt-1.5 w-full text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
              </label>
              {mode === "register" && (
                <label className="flex items-start gap-2.5 text-[13px] leading-relaxed text-[#475569] cursor-pointer">
                  <input type="checkbox" checked={acceptTerms} onChange={(e) => setAcceptTerms(e.target.checked)} className="mt-0.5 w-4 h-4 accent-[#2563EB] shrink-0" />
                  <span>{t('auth_terms')}</span>
                </label>
              )}
              {error && <div className="rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm px-3.5 py-2.5 flex items-start gap-2"><TriangleAlert size={15} className="shrink-0 mt-0.5" />{error}</div>}
              <button type="submit" disabled={busy} className="w-full inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white font-semibold text-sm px-5 py-3.5 rounded-xl transition-colors">
                {busy ? <LoaderCircle size={16} className="animate-spin" /> : <Lock size={15} />} {mode === "login" ? t('auth_submit_login') : t('auth_submit_register')}
              </button>
            </form>
            {trialKey && pendingAuth && (
              <div className="mt-4 rounded-xl border border-emerald-300 bg-emerald-50 p-4 fade-up">
                <div className="text-sm font-bold text-emerald-700 flex items-center gap-2"><Check size={15} /> Account created — your free trial key is ready</div>
                <p className="text-xs text-[#475569] mt-1">Save it now — the full secret is shown only once (the dashboard stores only its hash):</p>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[12px] font-semibold bg-white border border-emerald-200 rounded-lg px-2.5 py-1.5 break-all flex-1 min-w-[180px]">{trialKey.key}</span>
                  <CopyBtn text={trialKey.key} label="Copy trial key" toast={() => undefined} />
                </div>
                <button onClick={() => onAuth(pendingAuth.user, pendingAuth.token)} className="mt-3 w-full inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold text-sm px-4 py-3 rounded-xl transition-colors">Continue to Dashboard <ArrowRight size={15} /></button>
              </div>
            )}
            <p className="mt-4 text-center text-xs text-[#94A3B8] leading-relaxed">Passwords are stored as scrypt hashes. API keys are stored as SHA-256 hashes. Scan evidence contains no source code.</p>
          </div>
          <button onClick={() => go("/")} className="mt-4 w-full text-center text-sm font-semibold text-[#2563EB] hover:text-[#1D4ED8]">{t('auth_back')}</button>
        </div>
      </main>
    </div>
  );
}

/* ------------------------------ dashboard ------------------------------ */
function scoreTone(s: number | null) {
  if (s === null) return "text-[#475569]";
  if (s >= 80) return "text-emerald-600";
  if (s >= 60) return "text-amber-600";
  return "text-red-600";
}

function snippetFor(framework: string, key: string): { install: string; code: string } {
  const k = key || "dh_once_…";
  if (framework === "fastify") {
    return {
      install: "npm install @fastify/middie @debughunter/agent",
      code: `import Fastify from "fastify";\nimport middie from "@fastify/middie";\nimport { debugHunterMiddleware } from "@debughunter/agent";\n\nconst app = Fastify();\nawait app.register(middie);\napp.use(debugHunterMiddleware({\n  apiKey: "${k}",\n  serverUrl: "${api.base}",\n}));\nawait app.listen({ port: 3000 });`,
    };
  }
  if (framework === "nextjs") {
    return {
      install: "npm install @debughunter/agent",
      code: `// custom server (server.ts) — the SDK is connect-compatible\nimport express from "express";\nimport { debugHunterMiddleware } from "@debughunter/agent";\n\nconst api = express();\napi.use(debugHunterMiddleware({ apiKey: "${k}", serverUrl: "${api.base}" }));\napi.use("/api", yourApiRouter);\napi.listen(3000);`,
    };
  }
  return {
    install: "npm install @debughunter/agent",
    code: `import express from "express";\nimport { debugHunterMiddleware } from "@debughunter/agent";\n\nconst app = express();\napp.use(debugHunterMiddleware({\n  apiKey: "${k}",\n  serverUrl: "${api.base}",\n  mode: "local", // localhost app → probes run here; omit for public URL (remote)\n}));\napp.use(express.json());\napp.listen(3000); // ← run your app: handshake in ~2s`,
  };
}

function AuditTable({ keys, onView, onDelete }: { keys: KeyListItem[]; onView: (k: KeyListItem) => void; onDelete?: (k: KeyListItem) => void }) {
  if (keys.length === 0) {
    return <p className="py-8 text-center text-sm text-[#94A3B8]">No keys yet. Generate one above — it will be stored in SQLite via the backend.</p>;
  }
  return (
    <div className="overflow-x-auto thin-scroll">
      <table className="w-full text-sm min-w-[720px]">
        <thead>
          <tr className="text-left text-[11px] uppercase tracking-wider text-[#475569] border-b border-[#E2E8F0]">
            <th className="font-bold py-3 pr-4 pl-1">Project Name</th>
            <th className="font-bold py-3 px-4">API Key (masked)</th>
            <th className="font-bold py-3 px-4">Key Status</th>
            <th className="font-bold py-3 px-4">Security Score</th>
            <th className="font-bold py-3 px-4">Vulnerabilities</th>
            <th className="font-bold py-3 pl-4 text-right">Action</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((k) => (
            <tr key={k.id} className="border-b border-[#F1F5F9] last:border-0 hover:bg-[#F8FAFC] transition-colors">
              <td className="py-3.5 pr-4 pl-1">
                <div className="font-semibold text-[#0F172A]">{k.projectName}</div>
                <div className="text-xs text-[#94A3B8]">{formatDate(k.createdAt)}{k.targetUrl ? ` · ${k.targetUrl}` : ""}</div>
              </td>
              <td className="py-3.5 px-4 font-mono text-xs text-[#475569]">{k.keyMasked}</td>
              <td className="py-3.5 px-4">
                {k.status === "EXPIRED" ? <StatusPill tone="red"><Flame size={11} /> EXPIRED (USED)</StatusPill>
                  : k.status === "SCANNING" ? <StatusPill tone="amber"><LoaderCircle size={11} className="animate-spin" /> SCANNING</StatusPill>
                  : <StatusPill tone="green"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500 pulse-dot" /> READY</StatusPill>}
              </td>
              <td className={`py-3.5 px-4 font-extrabold ${scoreTone(k.securityScore)}`}>{k.securityScore === null ? "—" : `${k.securityScore} / 100`}</td>
              <td className="py-3.5 px-4 text-[#475569] font-medium">{k.vulnerabilityCount === null ? "Not scanned yet" : `${k.vulnerabilityCount} found`}</td>
              <td className="py-3.5 pl-4 text-right">
                <div className="inline-flex items-center gap-1.5">
                  <button onClick={() => onView(k)} className="inline-flex items-center gap-1 text-[13px] font-semibold text-[#2563EB] hover:text-[#1D4ED8] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] px-3 py-1.5 rounded-lg transition-colors">
                    <FileText size={13} /> {k.reportId || k.status === "EXPIRED" ? "View Report" : k.status === "SCANNING" ? "Live Scan" : "Waiting for SDK"}
                  </button>
                  {onDelete && k.userId && (
                    <button onClick={() => onDelete(k)} aria-label={`Delete ${k.projectName}`} title="Delete key & report (privacy: erase my data)" className="p-2 rounded-lg border border-[#E2E8F0] bg-white text-[#94A3B8] hover:text-red-600 hover:border-red-200 hover:bg-red-50 transition-colors">
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Dashboard({ go, toast, user }: { go: (p: string) => void; toast: (m: string) => void; user: { id?: string; email: string } | null }) {
  const [tab, setTab] = useState<"overview" | "scan" | "history" | "billing">("overview");
  const [project, setProject] = useState("my-api");
  const [framework, setFramework] = useState("express");
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [aiInfo, setAiInfo] = useState("");
  const [keys, setKeys] = useState<KeyListItem[]>([]);
  const [generated, setGenerated] = useState<GeneratedKey | null>(null);
  const [activeKeyId, setActiveKeyId] = useState<string | null>(null);
  const [scan, setScan] = useState<ScanStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [passiveUrl, setPassiveUrl] = useState("");
  const [externalUrl, setExternalUrl] = useState("");
  const [scanMode, setScanMode] = useState<"link" | "repo">("link");
  const [attackInfo, setAttackInfo] = useState<{ total: number; active: number; passive: number; manual: number } | null>(null);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [ciPlainToken, setCiPlainToken] = useState<string | null>(null);
  const [ciBusy, setCiBusy] = useState(false);
  const termRef = useRef<HTMLDivElement>(null);

  // Auth guard: dashboard is private — only your own keys/reports are visible.
  // Don't bounce while an OAuth session adoption is in flight (token present, profile loading).
  useEffect(() => { if (!user && !getToken()) go("/login"); }, [user, go]);

  const loadKeys = useCallback(async () => {
    try {
      const h = await api.health();
      setBackendOnline(true);
      setAiInfo(h.ai === "gemini" ? `Gemini (${h.model})` : "local analyst — set GEMINI_API_KEY for Gemini");
      setKeys(await api.listKeys());
      return true;
    } catch {
      setBackendOnline(false);
      return false;
    }
  }, [user?.id]);

  useEffect(() => { void loadKeys(); }, [loadKeys]);

  // GitHub repo panel state. These were referenced but never declared, which crashed the dashboard at render.
  const ghConnected = Boolean((user as { githubConnected?: boolean } | null)?.githubConnected);
  const [ghRepos, setGhRepos] = useState<GithubRepo[] | null>(null);
  const [ghError, setGhError] = useState<string | null>(null);
  const [ghLoading, setGhLoading] = useState(false);
  const [ghLiveUrls, setGhLiveUrls] = useState<Record<string, string>>({});
  const [ghBusyRepo, setGhBusyRepo] = useState<string | null>(null);
  const [ghFilter, setGhFilter] = useState("");

  const loadGhRepos = useCallback(async () => {
    setGhLoading(true);
    try {
      const r = await api.githubRepos();
      if (r.connected === false) {
        // Email/Google-only account: keep the section hidden entirely (200-shaped, no console error).
        setGhRepos(null);
        setGhError(null);
        return false;
      }
      setGhRepos(r.repos);
      if (r.repos.length) {
        setSelectedRepo((prev) => prev || r.repos[0].fullName);
        if (r.repos[0].homepage) setGhLiveUrls((prev) => (prev[r.repos[0].fullName] ? prev : { ...prev, [r.repos[0].fullName]: r.repos[0].homepage ?? "" }));
      }
      // Expired token / upstream hint arrives as 200 + message — render inline, don't throw.
      setGhError(r.message ?? null);
      return !r.message;
    } catch (e) {
      setGhRepos((prev) => prev ?? []);
      setGhError(e instanceof Error ? e.message : "GitHub loyihalari yuklanmadi");
      return false;
    } finally {
      setGhLoading(false);
    }
  }, []);

  // Only call /api/github/repos when GitHub is actually connected — email-only
  // accounts never trigger the request at all (no console 400 noise).
  useEffect(() => { if (user && ghConnected) void loadGhRepos(); }, [user, ghConnected, loadGhRepos]);

  // 120-katalog ma'lumoti (Tekshiruv bo'limidagi umumiy qism uchun)
  useEffect(() => {
    if (tab !== "scan" || attackInfo) return;
    api.attackCatalog()
      .then((c) => setAttackInfo({ total: c.total, active: c.active, passive: c.passive, manual: c.manual }))
      .catch(() => setAttackInfo({ total: 120, active: 52, passive: 16, manual: 52 }));
  }, [tab, attackInfo]);

  // Poll the active scan until it completes (report present) or the key burns.
  useEffect(() => {
    if (!activeKeyId) return;
    let stopped = false;
    let timer: number | undefined;
    const tick = async () => {
      try {
        const s = await api.scanStatus(activeKeyId);
        if (stopped) return;
        setScan(s);
        if (s.report) {
          toast(`Scan complete — score ${s.report.securityScore}/100, key burned`);
          void loadKeys();
          return;
        }
        timer = window.setTimeout(tick, 1500);
      } catch {
        if (!stopped) timer = window.setTimeout(tick, 2500);
      }
    };
    void tick();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [activeKeyId, loadKeys, toast]);

  useEffect(() => { termRef.current?.scrollTo({ top: termRef.current.scrollHeight, behavior: "smooth" }); }, [scan?.logs.length]);

  const generate = async () => {
    if (backendOnline === false) { toast(`Backend offline — run: npm run server`); return; }
    setBusy(true);
    try {
      const g = await api.generateKey(project.trim() || "unnamed-project");
      setGenerated(g);
      setActiveKeyId(g.id);
      setScan(null);
      toast("One-time key minted by backend (status READY)");
      await loadKeys();
    } catch (e) {
      toast(e instanceof Error ? e.message : "Key generation failed");
    } finally { setBusy(false); }
  };

  const runDemo = async () => {
    if (backendOnline === false) { toast(`Backend offline — run: npm run server`); return; }
    setBusy(true);
    try {
      const r = await api.runDemoScan(project.trim() || "demo-vulnerable-app");
      setGenerated({
        id: r.keyId, key: r.key, status: r.status, projectName: project.trim() || "demo-vulnerable-app",
        createdAt: new Date().toISOString(),
        integration: { install: "", code: "", note: "" },
      });
      setActiveKeyId(r.keyId);
      setScan(null);
      toast(`Demo app spawned on :${r.demoPort} — SDK handshake in ~2s, real probes running`);
      await loadKeys();
    } catch (e) {
      toast(e instanceof Error ? e.message : "Demo scan failed to start");
    } finally { setBusy(false); }
  };

  // "example.com" / "localhost:3000" → to'liq URL; haqiqiy yaroqsiz bo'lsa null
  // (so'rov yuborilmaydi — backend 400 qaytarishiga hojat qolmaydi).
  const normalizeUrl = (raw: string): string | null => {
    const t = raw.trim();
    if (!t) return null;
    const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(t) ? t
      : /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?(\/|$)/.test(t) ? `http://${t}` : `https://${t}`;
    try {
      const u = new URL(withScheme);
      return (u.protocol === "http:" || u.protocol === "https:") && u.hostname ? u.toString() : null;
    } catch { return null; }
  };

  const runPassive = async (override?: string) => {
    if (backendOnline === false) { toast(`Backend offline — run: npm run server`); return; }
    const url = normalizeUrl(override ?? passiveUrl);
    if (!url) { toast("URL noto'g'ri — host yoki to'liq link kiriting (masalan: example.com)"); return; }
    setPassiveUrl(url);
    setBusy(true);
    try {
      const r = await api.passiveScan(url);
      setGenerated({
        id: r.keyId, key: r.key, status: r.status, projectName: `${new URL(r.targetUrl).hostname} (passive audit)`,
        createdAt: new Date().toISOString(), integration: { install: "", code: "", note: "" },
      });
      setActiveKeyId(r.keyId);
      setScan(null);
      toast("Passive audit started — one GET request, headers only");
      await loadKeys();
    } catch (e) {
      toast(scanStartError(e, "Passive audit failed to start"));
    } finally { setBusy(false); }
  };

  const runExternal = async () => {
    if (backendOnline === false) { toast(`Backend offline — run: npm run server`); return; }
    const url = normalizeUrl(externalUrl);
    if (!url) { toast("URL noto'g'ri — host yoki to'liq link kiriting (masalan: example.com)"); return; }
    setExternalUrl(url);
    setBusy(true);
    try {
      const r = await api.externalScan(url);
      setGenerated({
        id: r.keyId, key: r.key, status: r.status, projectName: `${new URL(r.targetUrl).hostname} (external DAST)`,
        createdAt: new Date().toISOString(), integration: { install: "", code: "", note: "" },
      });
      setActiveKeyId(r.keyId);
      setScan(null);
      toast("To'liq tekshiruv boshlandi — crawl + barcha 120 attack shu ilovaga ishlatilmoqda");
      await loadKeys();
    } catch (e) {
      toast(scanStartError(e, "External scan failed to start"));
    } finally { setBusy(false); }
  };

  // "Mening loyihalarim" → "Loyihani tekshirish": to'liq tekshiruv shu
  // ilovaning o'zida bajariladi — kalit olish, SDK qo'shish, clone qilish
  // kerak emas. Server GitHub'dagi kodni statik tahlil qiladi; jonli URL
  // (repo homepage yoki foydalanuvchi kiritgan) bo'lsa to'liq DAST ham
  // ishlaydi — natija monitor/hisobotda chiqadi.
  const scanRepoFull = async (repo: GithubRepo) => {
    const rawLive = (ghLiveUrls[repo.fullName] ?? repo.homepage ?? "").trim();
    const liveUrl = rawLive ? normalizeUrl(rawLive) : "";
    if (rawLive && !liveUrl) { toast("Jonli URL noto'g'ri — host yoki to'liq link kiriting"); return; }
    if (liveUrl) setGhLiveUrls((prev) => ({ ...prev, [repo.fullName]: liveUrl }));
    setGhBusyRepo(repo.fullName);
    try {
      const r = await api.githubScan(repo.fullName, liveUrl || undefined);
      setGenerated(null);
      setActiveKeyId(r.keyId);
      setScan(null);
      setProject(repo.name);
      toast(`To'liq tekshiruv boshlandi: ${repo.fullName}${liveUrl ? " + jonli DAST" : " (faqat statik kod)"} — monitor'da kuzating`);
      await loadKeys();
      requestAnimationFrame(() => document.querySelector(".dh-monitor-anchor")?.scrollIntoView({ behavior: "smooth", block: "start" }));
    } catch (e) {
      toast(e instanceof Error ? e.message : "Tekshiruv boshlanmadi");
    } finally { setGhBusyRepo(null); }
  };

  const genCiToken = async () => {
    setCiBusy(true);
    try {
      const r = await api.generateCiToken();
      setCiPlainToken(r.token);
      toast("CI token generated — copy it into your GitHub Actions secret (shown once)");
    } catch (e) { toast(e instanceof Error ? e.message : "CI token generation failed"); }
    finally { setCiBusy(false); }
  };
  const revokeCiToken = async () => {
    setCiBusy(true);
    try { await api.revokeCiToken(); setCiPlainToken(null); toast("CI token revoked"); }
    catch (e) { toast(e instanceof Error ? e.message : "Revoke failed"); }
    finally { setCiBusy(false); }
  };

  const viewKey = (k: KeyListItem) => {
    if (k.reportId || k.status === "EXPIRED") { go(`/report/${k.id}`); return; }
    setActiveKeyId(k.id);
    setTab("overview");
    toast(k.status === "SCANNING" ? "Showing live scan progress" : "Key is READY — start your app with the SDK to trigger the handshake");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const deleteKey = async (k: KeyListItem) => {
    if (!window.confirm(`Delete key ${k.keyMasked} and its report permanently? This erases the stored scan data for "${k.projectName}".`)) return;
    try {
      await api.deleteKey(k.id);
      toast("Key and report deleted");
      if (activeKeyId === k.id) { setActiveKeyId(null); setScan(null); }
      await loadKeys();
    } catch (e) {
      toast(e instanceof Error ? e.message : "Delete failed");
    }
  };

  const snippet = useMemo(() => snippetFor(framework, generated?.key ?? ""), [framework, generated?.key]);
  const readyCount = keys.filter((k) => k.status === "READY").length;
  const ghFiltered = (ghRepos ?? []).filter((r) => !ghFilter.trim() || `${r.fullName} ${r.description} ${r.language ?? ""}`.toLowerCase().includes(ghFilter.trim().toLowerCase()));
  const scanning = scan?.status === "SCANNING";
  const doneSteps = scan ? scan.steps.filter((s) => s.status === "done").length : 0;
  const progress = scan ? Math.round(((doneSteps + (scan.steps.some((s) => s.status === "running") ? 0.5 : 0)) / Math.max(1, scan.steps.length)) * 100) : 0;

  const navItems = [
    { id: "overview" as const, label: t('dash_overview'), icon: LayoutDashboard },
    { id: "scan" as const, label: "Tekshiruv", icon: ScanSearch },
    { id: "history" as const, label: t('dash_history'), icon: History },
    { id: "billing" as const, label: t('dash_billing'), icon: CreditCard },
  ];

  if (!user) return null;

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex flex-col lg:flex-row">
      <aside className="lg:w-[248px] shrink-0 bg-white border-b lg:border-b-0 lg:border-r border-[#E2E8F0] lg:sticky lg:top-0 lg:h-screen flex flex-col no-print">
        <div className="p-4 lg:p-5 border-b border-[#E2E8F0] flex items-center justify-between">
          <Logo onClick={() => go("/")} />
          <button onClick={() => go("/")} className="lg:hidden text-xs font-semibold text-[#2563EB]">← Site</button>
        </div>
        <nav className="flex lg:flex-col gap-1 px-3 py-3 overflow-x-auto thin-scroll">
          {navItems.map((it) => (
            <button key={it.id} onClick={() => setTab(it.id)} className={`flex items-center gap-2.5 whitespace-nowrap text-sm font-semibold px-3 py-2.5 rounded-lg transition-colors ${tab === it.id ? "bg-[#EFF6FF] text-[#2563EB]" : "text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A]"}`}>
              <it.icon size={17} /> {it.label}
              {it.id === "billing" && readyCount > 0 && <span className="ml-auto text-[11px] font-bold bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE] px-1.5 py-0.5 rounded-md">{readyCount} ready</span>}
            </button>
          ))}
          <button onClick={() => go("/docs")} className="flex items-center gap-2.5 whitespace-nowrap text-sm font-semibold px-3 py-2.5 rounded-lg text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A] transition-colors">
            <BookOpen size={17} /> {t('nav_docs')}
          </button>
        </nav>
        <div className="mt-4 p-4 sm:p-6 rounded-xl border border-[#E2E8F0] bg-white">
          <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className={`${backendOnline ? "bg-emerald-100 text-emerald-800" : "bg-red-100 text-red-800"} rounded-xl px-2.5 py-1.5 text-[10px] font-bold`}>{backendOnline ? 'Online' : 'Offline'}</span>
              {backendOnline && <span className="text-[10px] font-medium text-[#0F172A]">· AI: {aiInfo}</span>}
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-bold text-[#2563EB]">{readyCount} READY</span>
              {generated && <StatusPill tone="green"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500 pulse-dot" /> Connected</StatusPill>}
            </div>
          </div>
          <button onClick={() => go("/")} className="text-[10px] font-medium text-[#64748B] hover:text-[#0F172A]">{t('auth_back')}</button>
        </div>
      </aside>

      <main className="flex-1 min-w-0">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 py-6 sm:py-8">
          {backendOnline === false && (
            <div className="mb-5 rounded-2xl border border-red-200 bg-red-50 p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center gap-3 fade-up">
              <TriangleAlert size={22} className="text-red-500 shrink-0" />
              <div className="flex-1 text-sm text-[#7F1D1D]">
                <b>Real backend not reachable at {api.base}.</b> Start it in a terminal: <span className="font-mono font-bold bg-white border border-red-200 rounded px-1.5 py-0.5">npm run server</span> — then retry. Nothing on this page is simulated.
              </div>
              <button onClick={() => void loadKeys()} className="shrink-0 inline-flex items-center gap-2 bg-red-600 hover:bg-red-700 text-white text-sm font-semibold px-4 py-2.5 rounded-lg"><RotateCcw size={15} /> Retry</button>
            </div>
          )}

          {tab === "billing" ? (
            <div className="fade-up">
              <h1 className="text-2xl font-extrabold tracking-tight">Billing / Keys</h1>
              <p className="text-sm text-[#475569] mt-1">Pay-per-scan in the hosted product. In this self-hosted build, keys are minted locally by the backend and stored in SQLite (<span className="font-mono">data/debughunter.db</span>) — status is always server-truth.</p>
              <div className="mt-6 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
                <h3 className="font-bold flex items-center gap-2"><KeyRound size={17} className="text-[#2563EB]" /> All keys (GET /api/keys)</h3>
                <div className="mt-4"><AuditTable keys={keys} onView={viewKey} onDelete={(k) => void deleteKey(k)} /></div>
                <div className="mt-4 flex flex-wrap gap-2.5">
                  <button onClick={() => setTab("overview")} className="inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-sm font-semibold px-4 py-2.5 rounded-lg"><KeyRound size={15} /> Generate a one-time key</button>
                  <button onClick={() => void loadKeys()} className="inline-flex items-center gap-2 bg-white border border-[#E2E8F0] hover:border-slate-300 text-sm font-semibold px-4 py-2.5 rounded-lg"><RotateCcw size={15} /> Refresh from backend</button>
                </div>
                <div className="mt-5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="text-sm font-bold flex items-center gap-2"><Zap size={15} className="text-[#2563EB]" /> Payments webhook (Lemon Squeezy / Paddle / Payme / Click)</div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#475569]">To‘lov muvaffaqiyatli o‘tgach provideringiz quyidagi endpointga HMAC imzolangan webhook yuboradi — backend avtomatik `READY` kalit(lar) yaratib, hisobingizga biriktiradi:</p>
                  <div className="mt-2 font-mono text-[12px] bg-white border border-[#E2E8F0] rounded-lg px-3 py-2 overflow-x-auto whitespace-pre">POST {api.base}/api/webhooks/payments
x-webhook-signature: sha256=&lt;hmac-sha256(PAYMENTS_WEBHOOK_SECRET, rawBody)&gt;
x-webhook-id: evt_… (idempotent)
{"{"} "id":"evt_…", "userId":"…", "quantity":1, "projectName":"pro-scan" {"}"}</div>
                  <p className="mt-2 text-[11px] text-[#94A3B8]">Server tomonda `PAYMENTS_WEBHOOK_SECRET` env’ini provider secretiga tenglab qo‘ying. Xalqaro sotuv üçün Lemon Squeezy/Paddle, O‘zbekiston uchun Payme/Click merchant webhooklari ham shu bitta endpointga moslanadi.</p>
                </div>
                <div className="mt-5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-bold flex items-center gap-2"><CreditCard size={15} className="text-[#2563EB]" /> Buy audit keys</div>
                    <span className="text-xs font-semibold text-[#475569]">{keys.filter((k) => k.status === "READY").length} READY key(s) available</span>
                  </div>
                  <div className="mt-3 grid sm:grid-cols-3 gap-2.5">
                    {PLANS.map((p) => {
                      const url = CHECKOUT_URLS[p.name];
                      return (
                        <button key={p.name} onClick={() => {
                          if (url) window.open(checkoutLink(url, user), "_blank", "noopener");
                          else toast("Checkout not configured — set VITE_CHECKOUT_*_URL on the server");
                        }} className={`inline-flex items-center justify-center gap-2 text-sm font-semibold px-4 py-3 rounded-xl transition-colors ${p.tag ? "bg-[#2563EB] hover:bg-[#1D4ED8] text-white" : "bg-white border border-[#E2E8F0] hover:border-[#2563EB] hover:text-[#2563EB]"}`}>
                          {p.name} — ${p.price}
                        </button>
                      );
                    })}
                  </div>
                  <p className="mt-2 text-[11px] text-[#94A3B8]">Checkout URL’lar `VITE_CHECKOUT_STARTER_URL / _PRO_ / _TEAM_` env’laridan olinadi; tugma `user_id` va email’ni avtomatik biriktiradi — to‘lovdan keyin kalitlar shu yerga tushadi. <button onClick={() => void loadKeys()} className="font-semibold text-[#2563EB] underline">Refresh keys</button></p>
                </div>
                <div className="mt-5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="text-sm font-bold flex items-center gap-2"><KeyRound size={15} className="text-[#2563EB]" /> CI/CD token (GitHub Actions)</div>
                  <p className="mt-1 text-xs leading-relaxed text-[#475569]">Shaxsiy CI token yarating va repoingizdagi GitHub Actions secret’iga (`DEBUGHUNTER_CI_TOKEN`) qo‘ying. Workflow (Docs’dagi shablon) shu token bilan kalit mint qilib, auditni ishga tushiradi va CRITICAL bo‘lsa buildni to‘xtatadi.</p>
                  {ciPlainToken ? (
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[12px] font-semibold bg-white border border-emerald-200 rounded-lg px-2.5 py-1.5 break-all flex-1 min-w-[200px]">{ciPlainToken}</span>
                      <CopyBtn text={ciPlainToken} label="Copy token" toast={toast} />
                      <span className="text-[11px] text-red-500 font-semibold">Shown once — save it now</span>
                    </div>
                  ) : (
                    <div className="mt-3 flex flex-wrap gap-2.5">
                      <button disabled={ciBusy} onClick={() => void genCiToken()} className="inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-40 text-white text-sm font-semibold px-4 py-2.5 rounded-lg"><KeyRound size={14} /> Generate CI token</button>
                      <button disabled={ciBusy} onClick={() => void revokeCiToken()} className="inline-flex items-center gap-2 bg-white border border-red-200 text-red-600 hover:bg-red-50 disabled:opacity-40 text-sm font-semibold px-4 py-2.5 rounded-lg">Revoke</button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-end justify-between gap-3">
                <div>
                  <h1 className="text-2xl sm:text-[28px] font-extrabold tracking-tight">{tab === "history" ? t('dash_history') : tab === "scan" ? "Tekshiruv" : t('dash_title')}</h1>
                  <p className="text-sm text-[#475569] mt-1">{tab === "history" ? "Straight from SQLite via GET /api/keys — burned keys stay burned, reports stay forever." : tab === "scan" ? "Link orqali yoki repo orqali — ilovangizning o'zi to'liq 120 ta attack bilan jonli tekshiriladi (topilganlari #ID bilan hisobotda chiqadi)." : "Mint a real one-time key, attach the SDK to your app (or run the demo target), and watch live HTTP probes hit it."}</p>
                </div>
                <StatusPill tone={backendOnline ? "green" : "red"}>{backendOnline === null ? "checking backend…" : backendOnline ? `backend online · ${aiInfo}` : "backend offline"}</StatusPill>
              </div>

              {tab === "scan" && (
                <div className="fade-up">
                  {/* Umumiy ma'lumotlar — 120 attack katalogi + hisob holati */}
                  <div className="mt-6 grid grid-cols-2 lg:grid-cols-4 gap-3">
                    {[
                      { label: "Jami attack texnikalari", value: attackInfo ? `${attackInfo.total}` : "120", hint: "katalog (GET /api/attacks/catalog)" },
                      { label: "Avtomatik jonli probe", value: attackInfo ? `${attackInfo.active} active` : "52 active", hint: `+ ${attackInfo?.passive ?? 16} passive (headers/cookie/JWT)` },
                      { label: "Qo'lda tekshiriladigan", value: attackInfo ? `${attackInfo.manual}` : "52", hint: "auth/browser/OOB/DoS — avtomatik emas" },
                      { label: "Sizning hisobingiz", value: `${keys.length} scan`, hint: `${readyCount} READY kalit · backend ${backendOnline ? "online" : "offline"}` },
                    ].map((c) => (
                      <div key={c.label} className="bg-white border border-[#E2E8F0] rounded-2xl p-4">
                        <div className="text-[11px] font-bold tracking-wide text-[#94A3B8] uppercase">{c.label}</div>
                        <div className="mt-1 text-xl font-extrabold text-[#0F172A]">{c.value}</div>
                        <div className="mt-0.5 text-[11px] text-[#94A3B8]">{c.hint}</div>
                      </div>
                    ))}
                  </div>
                  <p className="mt-2.5 text-xs text-[#94A3B8] leading-relaxed">Har bir tekshiruvda shu ilovaning o‘zi (crawl qilingan endpointlari bilan birga) barcha mavjud attack’lar bilan uriladi — qaysi texnika tasdiqlansa, hisobotda <span className="font-mono font-bold text-red-500">#ID</span> bilan chiqadi, qolganlari “Passed checks” ga tushadi.</p>

                  {/* Rejim: link orqali / repo orqali */}
                  <UrlScanner />
                  <h2 className="mt-8 text-xs font-bold uppercase tracking-wide text-[#94A3B8]">Tezkor tekshiruv: link yoki repo</h2>
                  <section className="mt-3 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
                    <div className="grid grid-cols-2 gap-1.5 p-1.5 bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl max-w-md">
                      <button onClick={() => setScanMode("link")} className={`text-sm font-semibold px-3 py-2 rounded-lg flex items-center justify-center gap-2 ${scanMode === "link" ? "bg-white text-[#2563EB] border border-[#BFDBFE] shadow-sm" : "text-[#475569]"}`}><Globe size={15} /> Link orqali</button>
                      <button onClick={() => setScanMode("repo")} className={`text-sm font-semibold px-3 py-2 rounded-lg flex items-center justify-center gap-2 ${scanMode === "repo" ? "bg-white text-[#2563EB] border border-[#BFDBFE] shadow-sm" : "text-[#475569]"}`}><GitPullRequest size={15} /> Repo orqali</button>
                    </div>

                    {scanMode === "link" ? (
                      <div className="mt-5">
                        <label className="block">
                          <span className="text-xs font-bold tracking-wide text-[#0F172A]">ILOVA LINKI</span>
                          <input value={externalUrl} onChange={(e) => setExternalUrl(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void runExternal(); }} placeholder="example.com yoki https://sizning-ilovangiz.uz" className="mt-1.5 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
                        </label>
                        <p className="mt-1.5 text-xs text-[#94A3B8]">Sxema yozmasangiz ham bo‘ladi — <span className="font-mono">example.com</span> avtomatik <span className="font-mono">https://example.com</span> ga aylanadi, <span className="font-mono">localhost:3000</span> esa http bilan ishlaydi{externalUrl.trim() && normalizeUrl(externalUrl) ? <> · joriy maqsad: <span className="font-mono text-[#2563EB]">{normalizeUrl(externalUrl)}</span></> : null}.</p>
                        <div className="mt-3.5 flex flex-col sm:flex-row flex-wrap gap-2.5">
                          <button onClick={() => void runExternal()} disabled={busy || backendOnline === false} className="inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-40 text-white text-sm font-semibold px-5 py-3 rounded-xl"><Play size={16} /> To‘liq tekshiruv — 120 attack</button>
                          <button onClick={() => { const u = normalizeUrl(externalUrl); if (!u) { toast("Avval link kiriting"); return; } setPassiveUrl(u); void runPassive(u); }} disabled={busy || backendOnline === false} className="inline-flex items-center justify-center gap-2 bg-white border border-[#2563EB] text-[#2563EB] hover:bg-[#EFF6FF] disabled:opacity-40 text-sm font-semibold px-4 py-3 rounded-xl"><ShieldCheck size={15} /> Faqat passiv (headerlar)</button>
                        </div>
                        <p className="mt-2.5 text-xs text-[#94A3B8] leading-relaxed">To‘liq tekshiruv: sayt crawl qilinadi, endpointlar topiladi va o‘sha ilovaga barcha attack’lar (SQLi, XSS, SSRF, IDOR, upload, XXE, JWT, GraphQL…) yuboriladi. Faqat o‘z ilovangiz yoki ataylab zaif playgroundlarda ishlating — topilma bo‘lsa hisobot <b>History</b> da chiqadi.</p>
                      </div>
                    ) : (
                      <div className="mt-5">
                        {!ghConnected ? (
                          <div className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800 flex flex-col sm:flex-row sm:items-center gap-3">
                            <div className="flex-1"><b>GitHub ulanmagan.</b> Repo orqali tekshirish uchun GitHub orqali kirishingiz kerak — shunda <span className="font-mono">owner/repo</span> ro‘yxatingiz chiqadi va kod + jonli ilova to‘liq tekshiriladi.</div>
                            <button onClick={() => go("/login")} className="shrink-0 text-xs font-semibold px-3 py-2 rounded-lg bg-[#0F172A] text-white hover:bg-[#1E293B]">GitHub orqali kirish</button>
                          </div>
                        ) : (
                          <>
                            <label className="block">
                              <span className="text-xs font-bold tracking-wide text-[#0F172A]">REPO TANLANG</span>
                              <select value={selectedRepo} onChange={(e) => { setSelectedRepo(e.target.value); const r = (ghRepos ?? []).find((x) => x.fullName === e.target.value); if (r?.homepage) setGhLiveUrls((prev) => ({ ...prev, [r.fullName]: r.homepage ?? "" })); }} className="mt-1.5 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white">
                                <option value="">{ghRepos === null ? "Repolar yuklanmoqda…" : ghRepos.length ? "— repo tanlang —" : "Repo topilmadi"}</option>
                                {(ghRepos ?? []).map((r) => <option key={r.id} value={r.fullName}>{r.fullName}{r.language ? ` · ${r.language}` : ""}{r.homepage ? " · jonli URL bor" : ""}</option>)}
                              </select>
                            </label>
                            {selectedRepo && (
                              <label className="block mt-3.5">
                                <span className="text-xs font-bold tracking-wide text-[#0F172A]">JONLI ILOVA URL — to‘liq 120 attack aynan shu ilovaga ishlashi uchun</span>
                                <input value={ghLiveUrls[selectedRepo] ?? (ghRepos ?? []).find((r) => r.fullName === selectedRepo)?.homepage ?? ""} onChange={(e) => setGhLiveUrls((prev) => ({ ...prev, [selectedRepo]: e.target.value }))} placeholder="example.com yoki https://sizning-ilovangiz.uz" className="mt-1.5 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
                              </label>
                            )}
                            {ghError && <div className="mt-2 text-xs text-amber-700">{ghError}</div>}
                            <div className="mt-3.5 flex flex-col sm:flex-row flex-wrap gap-2.5">
                              <button
                                onClick={() => { const r = (ghRepos ?? []).find((x) => x.fullName === selectedRepo); if (!r) { toast("Avval repo tanlang"); return; } void scanRepoFull(r); }}
                                disabled={!selectedRepo || backendOnline === false || ghBusyRepo === selectedRepo}
                                className="inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-40 text-white text-sm font-semibold px-5 py-3 rounded-xl"
                              >
                                {ghBusyRepo === selectedRepo ? <LoaderCircle size={16} className="animate-spin" /> : <Play size={16} />} Repo + ilovani to‘liq tekshirish — 120 attack
                              </button>
                              <button onClick={() => void loadGhRepos()} disabled={ghLoading} className="inline-flex items-center justify-center gap-2 bg-white border border-[#E2E8F0] hover:border-[#2563EB] text-sm font-semibold px-4 py-3 rounded-xl disabled:opacity-40">
                                {ghLoading ? <LoaderCircle size={15} className="animate-spin" /> : <RotateCcw size={15} />} Repolarni yangilash
                              </button>
                            </div>
                            <p className="mt-2.5 text-xs text-[#94A3B8] leading-relaxed">Ish tartibi: kodning o‘zi statik tekshiriladi (maxfiy kalitlar, zaif naqshlar) <b>va</b> jonli URL bo‘lsa o‘sha ilovaga crawl + barcha 120 attack yuboriladi — natija pastdagi holat va <b>History</b> hisobotida chiqadi. Jonli URL bo‘lmasa faqat statik kod tekshiriladi (attack’lar yuboradigan ilova bo‘lmaydi).</p>
                          </>
                        )}
                      </div>
                    )}
                  </section>

                  {/* Jonli holat shu bo'limda ham ko'rinadi (monitor Overview'da) */}
                  {scan && (
                    <section className="mt-5 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-5">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="text-sm font-bold text-white flex items-center gap-2"><Terminal size={16} className="text-[#60A5FA]" /> {scanning ? `Tekshirilmoqda… ${progress}%` : scan.report ? `Tayyor — ball ${scan.report.securityScore}/100` : "Holat kutilmoqda"}</div>
                        {scan.report && <button onClick={() => go(`/report/${scan.keyId}`)} className="text-xs font-semibold bg-[#2563EB] hover:bg-[#1D4ED8] text-white px-3 py-2 rounded-lg">Hisobotni ko‘rish</button>}
                      </div>
                      <div className="mt-3 h-1.5 bg-[#1E293B] rounded-full overflow-hidden"><div className="h-full bg-[#2563EB] transition-all duration-500" style={{ width: `${progress}%` }} /></div>
                      <div className="mt-3 space-y-1 max-h-44 overflow-y-auto thin-scroll font-mono text-[11px] leading-relaxed">
                        {scan.logs.slice(-10).map((l, i) => <div key={i} className={l.level === "crit" ? "text-red-400" : l.level === "warn" ? "text-amber-300" : l.level === "ok" ? "text-emerald-300" : "text-[#94A3B8]"}>[{l.ts}] {l.text}</div>)}
                        {scan.error && <div className="text-red-400">Xato: {scan.error}</div>}
                      </div>
                    </section>
                  )}
                </div>
              )}

              {tab === "overview" && (
                <>
                  {(ghConnected || ghRepos !== null) && (
                    <section className="mt-6 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5">
                          <span className="grid place-items-center w-9 h-9 rounded-lg bg-[#0F172A] text-white"><GitPullRequest size={18} /></span>
                          <div>
                            <h2 className="font-bold text-lg leading-tight">Mening loyihalarim</h2>
                            <p className="text-xs text-[#94A3B8]">GitHub repositoriyalari · “Loyihani tekshirish” — to'liq tekshiruv shu yerda, kalit kerak emas</p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <input value={ghFilter} onChange={(e) => setGhFilter(e.target.value)} placeholder="Loyihani qidirish…" className="w-[180px] text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-3 py-2 outline-none focus:border-[#2563EB] focus:ring-2 focus:ring-[#2563EB]/15" />
                          <button onClick={() => void loadGhRepos()} disabled={ghLoading} className="inline-flex items-center gap-1.5 text-sm font-semibold px-3 py-2 rounded-lg bg-white border border-[#E2E8F0] hover:border-[#2563EB] text-[#2563EB] disabled:opacity-40">
                            {ghLoading ? <LoaderCircle size={14} className="animate-spin" /> : <RotateCcw size={14} />} Yangilash
                          </button>
                        </div>
                      </div>

                      {ghLoading && ghRepos === null ? (
                        <div className="mt-5 flex items-center gap-2 text-sm text-[#475569]"><LoaderCircle size={16} className="animate-spin" /> GitHub loyihalari yuklanmoqda…</div>
                      ) : ghError && (ghRepos === null || ghRepos.length === 0) ? (
                        <div className="mt-5 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800 flex flex-col sm:flex-row sm:items-center gap-3">
                          <div className="flex-1"><b>GitHub loyihalari yuklanmadi.</b> {ghError}</div>
                          <button onClick={() => void loadGhRepos()} className="shrink-0 text-xs font-semibold px-3 py-2 rounded-lg bg-white border border-amber-300 hover:border-amber-500">Qayta urinish</button>
                        </div>
                      ) : (
                        <>
                          <div className="mt-1.5 text-xs text-[#94A3B8]">{ghRepos?.length ?? 0} ta repo · oxirgi push bo'yicha saralangan</div>
                          <div className="mt-4 grid sm:grid-cols-2 gap-3">
                            {ghFiltered.map((repo) => (
                              <div key={repo.id} className="rounded-xl border border-[#E2E8F0] p-4 hover:border-[#2563EB] transition-colors">
                                <div className="flex items-start justify-between gap-2">
                                  <a href={repo.htmlUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 font-bold text-sm text-[#0F172A] hover:text-[#2563EB] break-all">
                                    {repo.name} <ExternalLink size={12} className="shrink-0 text-[#94A3B8]" />
                                  </a>
                                  <span className={`shrink-0 text-[10px] font-bold px-2 py-0.5 rounded-full border ${repo.isPrivate ? "bg-amber-50 border-amber-200 text-amber-700" : "bg-emerald-50 border-emerald-200 text-emerald-700"}`}>{repo.isPrivate ? "Private" : "Public"}</span>
                                </div>
                                <div className="mt-0.5 font-mono text-[11px] text-[#94A3B8] break-all">{repo.fullName}</div>
                                {repo.description && <p className="mt-2 text-[13px] text-[#475569] leading-relaxed line-clamp-2">{repo.description}</p>}
                                <div className="mt-2 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-[11px] text-[#94A3B8]">
                                  {repo.language && <span className="font-semibold text-[#475569]">{repo.language}</span>}
                                  <span className="inline-flex items-center gap-1"><Star size={12} /> {repo.stars}</span>
                                  {repo.pushedAt && <span>yangilangan: {formatDate(repo.pushedAt)}</span>}
                                  {repo.archived && <span className="font-semibold text-amber-600">archived</span>}
                                </div>
                                {repo.homepage && <div className="mt-1.5 font-mono text-[11px] text-[#2563EB] truncate" title={repo.homepage}>{repo.homepage}</div>}
                                <div className="mt-3">
                                  <label className="block">
                                    <span className="text-[10px] font-bold tracking-wide text-[#94A3B8]">JONLI URL — IXTIYORIY (bo'lsa to'liq DAST ishlaydi)</span>
                                    <input
                                      value={ghLiveUrls[repo.fullName] ?? repo.homepage ?? ""}
                                      onChange={(e) => setGhLiveUrls((prev) => ({ ...prev, [repo.fullName]: e.target.value }))}
                                      placeholder="https://my-app.onrender.com"
                                      className="mt-1 w-full font-mono text-[11px] bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-2.5 py-2 outline-none focus:border-[#2563EB] focus:bg-white"
                                    />
                                  </label>
                                </div>
                                <div className="mt-2 flex flex-wrap gap-2">
                                  <button onClick={() => void scanRepoFull(repo)} disabled={ghBusyRepo === repo.fullName} className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-2 rounded-lg bg-[#2563EB] hover:bg-[#1D4ED8] text-white disabled:opacity-40">
                                    {ghBusyRepo === repo.fullName ? <LoaderCircle size={13} className="animate-spin" /> : <Play size={13} />} Loyihani tekshirish
                                  </button>
                                </div>
                                <p className="mt-2 text-[11px] leading-relaxed text-[#94A3B8]">Kod GitHub'dan statik tekshiriladi (maxfiy kalitlar, SQLi/XSS/SSRF naqshlari, JWT, CORS, zaif dependency'lar). Jonli URL kiritilgan bo'lsa — crawl + real HTTP probe'lar (auth, rate-limit, SQLi/XSS, JWT, headers) ham bajariladi. Clone/SDK/kalit kerak emas, natija pastdagi monitor va hisobotda chiqadi.</p>
                              </div>
                            ))}
                          </div>
                          {ghFiltered.length === 0 && (
                            <div className="mt-4 rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-sm text-[#475569] text-center">
                              {ghRepos?.length ? "So'rov bo'yicha repo topilmadi." : "GitHub hisobingizda repo topilmadi."}
                            </div>
                          )}
                          {ghError && <div className="mt-3 text-xs text-red-600">{ghError}</div>}
                        </>
                      )}
                    </section>
                  )}

                  <section className="mt-6 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
                    <div className="flex items-center gap-2.5">
                      <span className="grid place-items-center w-9 h-9 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]"><Radar size={18} /></span>
                      <div>
                        <h2 className="font-bold text-lg leading-tight">{t('dash_new_title')}</h2>
                        <p className="text-xs text-[#94A3B8]">Real key from POST /api/keys/generate · stored in SQLite</p>
                      </div>
                    </div>

                    <div className="mt-5 grid sm:grid-cols-2 gap-4">
                      <label className="block">
                        <span className="text-xs font-bold tracking-wide text-[#0F172A]">{t('dash_project')}</span>
                        <input value={project} onChange={(e) => setProject(e.target.value)} placeholder="my-awesome-api" className="mt-1.5 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15 transition" />
                      </label>
                      <label className="block">
                        <span className="text-xs font-bold tracking-wide text-[#0F172A]">{t('dash_framework')}</span>
                        <div className="mt-1.5 grid grid-cols-3 gap-1.5 p-1.5 bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl">
                          {[["express", "Express"], ["fastify", "Fastify"], ["nextjs", "Next.js API"]].map(([id, label]) => (
                            <button key={id} onClick={() => setFramework(id)} className={`text-[12px] font-semibold px-2 py-2 rounded-lg transition-colors ${framework === id ? "bg-white text-[#2563EB] border border-[#BFDBFE] shadow-sm" : "text-[#475569] border border-transparent hover:text-[#0F172A]"}`}>{label}</button>
                          ))}
                        </div>
                      </label>
                    </div>

                    <div className="mt-4 flex flex-col sm:flex-row flex-wrap gap-3">
                      <button onClick={() => void generate()} disabled={busy || backendOnline === false} className="inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-40 text-white text-sm font-semibold px-5 py-3 rounded-xl transition-colors">
                        {busy ? <LoaderCircle size={16} className="animate-spin" /> : <KeyRound size={16} />} {t('dash_generate')}
                      </button>
                      <button onClick={() => void runDemo()} disabled={busy || backendOnline === false} className="inline-flex items-center justify-center gap-2 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 text-white text-sm font-semibold px-5 py-3 rounded-xl transition-colors">
                        <Play size={16} /> {t('dash_run_demo')}
                      </button>
                    </div>
                    <p className="mt-2.5 text-xs text-[#94A3B8]">“Run Real Scan” spawns the bundled vulnerable app (auto port ≥4100) with the SDK attached; it handshakes in ~2s and the backend probes it with live HTTP. Or generate a key and attach the SDK to your own app, then just wait here — polling starts automatically.</p>

                    <div className="mt-4 rounded-xl border border-[#BFDBFE] bg-[#EFF6FF] p-4 flex flex-col sm:flex-row sm:items-center gap-3">
                      <div className="flex-1">
                        <div className="text-sm font-bold flex items-center gap-2 text-[#1D4ED8]"><ScanSearch size={15} /> Link yoki repo orqali tekshiruv</div>
                        <p className="mt-1 text-xs text-[#475569] leading-relaxed">Ilovangiz linkini kiriting yoki GitHub repoingizni tanlang — o‘sha ilovaning o‘zi to‘liq 120 ta attack bilan jonli tekshiriladi. Qisqa header-audit ham shu yerda.</p>
                      </div>
                      <button onClick={() => setTab("scan")} className="shrink-0 inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-sm font-semibold px-4 py-2.5 rounded-xl"><ScanSearch size={15} /> Tekshiruvga o‘tish</button>
                    </div>

                    {generated ? (
                      <div id="dh-generated-panel" className="mt-4 rounded-xl bg-[#0B1220] border border-[#1E293B] px-4 py-3.5 flex flex-wrap items-center gap-3">
                        <span className="font-mono text-sm sm:text-[15px] font-semibold text-white break-all flex-1 min-w-[200px]">{generated.key}</span>
                        <CopyBtn text={generated.key} label="Copy Key" dark toast={toast} />
                        {scan?.status === "EXPIRED" ? <StatusPill tone="red"><Flame size={11} /> EXPIRED (USED)</StatusPill>
                          : scanning ? <StatusPill tone="amber"><LoaderCircle size={11} className="animate-spin" /> SCANNING…</StatusPill>
                          : <StatusPill tone="green"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500 pulse-dot" /> READY TO CONNECT</StatusPill>}
                      </div>
                    ) : (
                      <div className="mt-4 rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-4 text-sm text-[#475569] flex items-center gap-2.5">
                        <KeyRound size={16} className="text-[#94A3B8] shrink-0" /> No key generated in this session yet — mint one above. It comes straight from the backend database.
                      </div>
                    )}

                    <div className="mt-5">
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                        <h3 className="text-sm font-bold flex items-center gap-2"><Code size={15} className="text-[#2563EB]" /> Quick Integration — real SDK</h3>
                        <CopyBtn text={`${snippet.install}\n${snippet.code}`} label="Copy snippet" toast={toast} />
                      </div>
                      <CodeBlock tone="dark" title={snippet.install} code={snippet.code} />
                      <div className="mt-2.5 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-[#94A3B8]">
                        <span className="inline-flex items-center gap-1.5"><Lock size={12} /> Runtime-only · routes mapped in-process</span>
                        <span className="inline-flex items-center gap-1.5"><Flame size={12} /> Key burns when the backend seals the report</span>
                        <button onClick={() => go("/docs")} className="font-semibold text-[#2563EB] hover:text-[#1D4ED8]">Full SDK docs →</button>
                      </div>
                    </div>
                  </section>

                  {/* Live scan monitor — real backend state */}
                  <section className="dh-monitor-anchor mt-5 bg-white border border-[#E2E8F0] rounded-2xl overflow-hidden">
                    <div className="px-5 sm:px-6 py-4 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
                      <h3 className="font-bold flex items-center gap-2"><Terminal size={17} className="text-[#2563EB]" /> {t('dash_monitor')}</h3>
                      {scan?.status === "EXPIRED" ? <StatusPill tone="red"><Flame size={11} /> KEY BURNED</StatusPill>
                        : scanning ? <StatusPill tone="amber"><LoaderCircle size={11} className="animate-spin" /> SCANNING · {progress}%</StatusPill>
                        : scan ? <StatusPill tone="slate">WAITING FOR SDK HANDSHAKE</StatusPill>
                        : <StatusPill tone="slate">NO ACTIVE SCAN</StatusPill>}
                    </div>
                    <div className="h-1.5 bg-[#F1F5F9]"><div className="h-full bg-[#2563EB] transition-all duration-500" style={{ width: `${progress}%` }} /></div>
                    <div className="grid lg:grid-cols-[300px_1fr]">
                      <ol className="p-5 space-y-4 border-b lg:border-b-0 lg:border-r border-[#E2E8F0]">
                        {(scan?.steps ?? []).map((s) => {
                          const done = s.status === "done";
                          const running = s.status === "running";
                          return (
                            <li key={s.id} className="flex gap-3">
                              <span className={`grid place-items-center w-7 h-7 rounded-full border shrink-0 mt-0.5 ${done ? "bg-emerald-500 border-emerald-500 text-white" : running ? "border-[#2563EB] text-[#2563EB] bg-[#EFF6FF]" : s.status === "error" ? "border-red-400 text-red-500 bg-red-50" : "border-[#E2E8F0] text-[#94A3B8] bg-white"}`}>
                                {done ? <Check size={14} strokeWidth={3} /> : running ? <LoaderCircle size={15} className="animate-spin" /> : s.status === "error" ? <X size={13} /> : <span className="text-[11px] font-bold">·</span>}
                              </span>
                              <div>
                                <div className={`text-sm font-semibold leading-snug ${done || running ? "text-[#0F172A]" : "text-[#94A3B8]"}`}>{s.label}{running ? " — running…" : ""}</div>
                                {(done || running) && s.detail && <div className="text-xs mt-0.5 font-mono text-[#94A3B8]">{s.detail}</div>}
                              </div>
                            </li>
                          );
                        })}
                        {!scan && (
                          <li className="text-sm text-[#94A3B8] leading-relaxed">Steps appear here once a key is generated. Polling <span className="font-mono text-xs">GET /api/scans/:keyId/status</span> every ~1.5s.</li>
                        )}
                      </ol>
                      <div ref={termRef} className="bg-[#0B1220] h-[300px] overflow-y-auto thin-scroll-dark p-4 sm:p-5 font-mono text-[12.5px] leading-[1.8]">
                        {scan && scan.logs.length > 0 ? (
                          <>
                            {scan.logs.map((l, i) => (
                              <div key={i} className="flex gap-3 whitespace-pre-wrap break-all">
                                <span className="text-slate-600 shrink-0">[{l.ts}]</span>
                                <span className={l.level === "crit" ? "text-red-400" : l.level === "warn" ? "text-amber-300" : l.level === "ok" ? "text-emerald-300" : "text-slate-300"}>{l.text}</span>
                              </div>
                            ))}
                            {scanning && <div className="text-slate-500 cursor-blink">▌</div>}
                            {scan.status === "EXPIRED" && (
                              <div className="mt-3 rounded-xl bg-red-500/10 border border-red-500/30 px-4 py-3 text-red-300">🔥 Report sealed in SQLite · one-time key burned server-side. Reuse will now get HTTP 403 forever.</div>
                            )}
                          </>
                        ) : (
                          <div className="text-slate-500">$ debughunter scan — waiting for a key / SDK handshake…<span className="cursor-blink text-slate-300"> ▌</span></div>
                        )}
                      </div>
                    </div>
                    {scan?.error && scan.status !== "EXPIRED" && (
                      <div className="px-5 sm:px-6 py-3 bg-red-50 border-t border-red-100 text-sm text-red-700 flex items-center gap-2"><TriangleAlert size={15} /> {scan.error}</div>
                    )}
                    {scan?.status === "EXPIRED" && scan.report && (
                      <div className="px-5 sm:px-6 py-4 bg-emerald-50 border-t border-emerald-100 flex flex-col sm:flex-row items-center justify-between gap-3 fade-up">
                        <div className="text-sm"><b>Scan complete.</b> <span className="text-[#475569]">{scan.report.vulnerabilities.filter((v) => v.confidence !== "demo").length} real vulnerabilities{scan.report.vulnerabilities.some((v) => v.confidence === "demo") ? ` (+${scan.report.vulnerabilities.filter((v) => v.confidence === "demo").length} intentional demo)` : ""} · score {scan.report.securityScore}/100 · AI: {scan.report.aiProvider}.</span></div>
                        <button onClick={() => go(`/report/${scan.keyId}`)} className="inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-sm font-semibold px-5 py-3 rounded-xl shrink-0 transition-colors">View AI Security Report <ArrowRight size={16} /></button>
                      </div>
                    )}
                  </section>
                </>
              )}

              <section className="mt-5 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
                <div className="flex items-center justify-between gap-3">
                  <h3 className="font-bold flex items-center gap-2"><History size={17} className="text-[#2563EB]" /> Audit History</h3>
                  {tab === "overview" && <button onClick={() => setTab("history")} className="text-sm font-semibold text-[#2563EB] hover:text-[#1D4ED8]">View all →</button>}
                </div>
                <AuditTable keys={keys} onView={viewKey} onDelete={(k) => void deleteKey(k)} />
                <p className="mt-3 text-xs text-[#94A3B8]">Source: GET /api/keys (SQLite). EXPIRED keys are permanently burned — handshake attempts with them return 403.</p>
              </section>
            </>
          )}
        </div>
      </main>
    </div>
  );
}

/* ------------------------------ report ------------------------------ */
function Report({ keyId, go, toast, user, onLogout }: { keyId: string; go: (p: string) => void; toast: (m: string) => void; user?: { email: string } | null; onLogout?: () => void }) {
  const [scan, setScan] = useState<ScanStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [filter, setFilter] = useState<"All" | Severity>("All");
  const [selectedRef, setSelectedRef] = useState<string | null>(null);
  const [fixTab, setFixTab] = useState<"patch" | "vuln">("patch");
  const [fixed, setFixed] = useState<Set<string>>(new Set());
  const [showPassed, setShowPassed] = useState(false);
  const [verifyKeyId, setVerifyKeyId] = useState<string | null>(null);
  const [verifyScan, setVerifyScan] = useState<ScanStatus | null>(null);
  const [showPr, setShowPr] = useState(false);
  const [prRepo, setPrRepo] = useState("");
  const [prToken, setPrToken] = useState(() => { try { return localStorage.getItem("dh_gh_token") ?? ""; } catch { return ""; } });
  const [prFiles, setPrFiles] = useState<{ path: string; content: string }[]>([]);
  const [prBusy, setPrBusy] = useState(false);
  const [prResult, setPrResult] = useState<string | null>(null);
  const [prError, setPrError] = useState<string | null>(null);

  useEffect(() => { if (!user) go("/login"); }, [user, go]);

  useEffect(() => {
    if (!user) return;
    let stopped = false;
    let timer: number | undefined;
    const tick = async () => {
      try {
        const s = await api.scanStatus(keyId);
        if (stopped) return;
        setScan(s);
        setLoadError(null);
        if (!s.report) timer = window.setTimeout(tick, 1800);
      } catch (e) {
        if (stopped) return;
        setLoadError(e instanceof Error ? e.message : "Could not load scan");
        timer = window.setTimeout(tick, 3000);
      }
    };
    void tick();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [keyId, user]);

  const report = scan?.report ?? null;
  const allFindings = useMemo(() => report?.vulnerabilities ?? [], [report]);
  // Intentional demo/fixture findings are shown separately and never counted/fixed as real risk.
  const findings = useMemo(() => allFindings.filter((f) => f.confidence !== "demo"), [allFindings]);
  const demoFindings = useMemo(() => allFindings.filter((f) => f.confidence === "demo"), [allFindings]);
  const counts = useMemo(() => ({
    CRITICAL: findings.filter((f) => f.severity === "CRITICAL").length,
    HIGH: findings.filter((f) => f.severity === "HIGH").length,
    MEDIUM: findings.filter((f) => f.severity === "MEDIUM").length,
    LOW: findings.filter((f) => f.severity === "LOW").length,
  }), [findings]);
  const filtered = filter === "All" ? findings : findings.filter((f) => f.severity === filter);
  const selected = findings.find((f) => f.ref === selectedRef) ?? filtered[0] ?? findings[0];
  const toggleFixed = (ref: string) => setFixed((prev) => { const n = new Set(prev); if (n.has(ref)) n.delete(ref); else { n.add(ref); toast("Finding marked as fixed"); } return n; });

  // Verify-fix polling
  useEffect(() => {
    if (!verifyKeyId) return;
    let stopped = false;
    let timer: number | undefined;
    const tick = async () => {
      try {
        const s = await api.scanStatus(verifyKeyId);
        if (stopped) return;
        setVerifyScan(s);
        if (!s.report && !s.error) timer = window.setTimeout(tick, 2000);
      } catch {
        if (!stopped) timer = window.setTimeout(tick, 3000);
      }
    };
    void tick();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [verifyKeyId]);

  const startVerify = async () => {
    try {
      const r = await api.verifyScan(keyId);
      setVerifyKeyId(r.keyId);
      setVerifyScan(null);
      toast("Free verify re-scan started — re-probing only the original findings");
    } catch (e) {
      toast(e instanceof Error ? e.message : "Verify could not start");
    }
  };

  const openPrModal = () => {
    setPrFiles(findings.map((v) => ({
      path: `.debughunter-fixes/${v.ref}.md`,
      content: `# ${v.title}\n\n- **Endpoint:** ${v.method} ${v.endpoint}\n- **Severity:** ${v.severity} (${v.cwe})\n\n## Attack vector\n${v.attackVector}\n\n## Vulnerable pattern\n\`\`\`\n${v.vulnerableCodeExample}\n\`\`\`\n\n## AI-recommended fix\n\`\`\`\n${v.patchedCode}\n\`\`\`\n`,
    })));
    setPrResult(null);
    setPrError(null);
    setShowPr(true);
  };

  const submitPr = async () => {
    setPrBusy(true);
    setPrError(null);
    try {
      const r = await api.createGitHubPR({ repo: prRepo.trim(), token: prToken.trim(), files: prFiles });
      setPrResult(r.prUrl);
      toast("Pull request created on GitHub");
    } catch (e) {
      setPrError(e instanceof Error ? e.message : "GitHub PR creation failed");
    } finally { setPrBusy(false); }
  };

  const verifyReport = verifyScan?.report ?? null;
  const verifyComparison = useMemo(() => {
    if (!verifyReport) return null;
    const keyOf = (v: { type?: string; method: string; endpoint: string }) => `${v.type ?? ""}|${v.method}|${v.endpoint}`;
    const newKeys = new Set(verifyReport.vulnerabilities.map(keyOf));
    const origKeys = new Set(findings.map(keyOf));
    return {
      fixed: findings.filter((v) => !newKeys.has(keyOf(v))),
      still: findings.filter((v) => newKeys.has(keyOf(v))),
      added: verifyReport.vulnerabilities.filter((v) => !origKeys.has(keyOf(v))),
    };
  }, [verifyReport, findings]);

  const header = (
    <div className="min-h-screen bg-[#F8FAFC]">
      <TopNav go={go} goAnchor={(id) => { go("/"); setTimeout(() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth" }), 80); }} toast={toast} user={user} onLogout={onLogout} />
      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 sm:py-8">
        <button onClick={() => go("/dashboard")} className="no-print text-sm font-semibold text-[#2563EB] hover:text-[#1D4ED8]">{t('rep_back')}</button>
        {/* Executive print/PDF summary — screen-hidden, print-only */}
        {report && scan && (
        <div className="hidden print:block mt-4 border border-black p-6 text-black">
          <div className="text-center border-b border-black pb-4">
            <div className="text-xl font-bold">DebugHunter AI — Executive Security Report</div>
            <div className="text-sm mt-1">{scan.projectName} · {formatDate(report.createdAt)} · Target: {report.targetUrl}</div>
            <div className="text-lg font-bold mt-2">Security Score: {report.securityScore} / 100</div>
            <div className="text-xs">Critical: {counts.CRITICAL} · High: {counts.HIGH} · Medium: {counts.MEDIUM} · Low: {counts.LOW} · Passed: {report.passedChecks.length} · AI: {report.aiProvider}</div>
          </div>
          {report.executiveSummary && <p className="text-sm mt-4">{report.executiveSummary}</p>}
          <table className="w-full text-left text-[12px] mt-4 border-collapse">
            <thead><tr><th className="border border-black px-2 py-1">Severity</th><th className="border border-black px-2 py-1">Finding</th><th className="border border-black px-2 py-1">Endpoint</th><th className="border border-black px-2 py-1">CWE</th></tr></thead>
            <tbody>{findings.map((v) => (<tr key={v.ref}><td className="border border-black px-2 py-1">{v.severity}</td><td className="border border-black px-2 py-1">{v.title}</td><td className="border border-black px-2 py-1 font-mono">{v.method} {v.endpoint}</td><td className="border border-black px-2 py-1">{v.cwe}</td></tr>))}</tbody>
          </table>
          <p className="text-[11px] mt-4">Generated by DebugHunter AI (gemini/local analyst over live probe evidence). Verify fixes with the free Re-Scan / Verify Fix included with this audit.</p>
        </div>
        )}
        {headerBody()}
      </main>
    </div>
  );

  function headerBody() {
    if (loadError && !scan) {
      return (
        <div className="mt-8 max-w-xl mx-auto text-center bg-white border border-red-200 rounded-2xl p-8 fade-up">
          <TriangleAlert size={32} className="mx-auto text-red-500" />
          <h1 className="mt-3 text-xl font-extrabold">Could not load this scan</h1>
          <p className="mt-2 text-sm text-[#475569]">{loadError}. Is the backend running? Start it with <span className="font-mono font-semibold">npm run server</span> (port 4000), then this page will auto-retry.</p>
          <button onClick={() => go("/dashboard")} className="mt-5 inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-5 py-3 rounded-xl"><LayoutDashboard size={16} /> Go to Dashboard</button>
        </div>
      );
    }
    if (!scan) {
      return <div className="mt-16 flex items-center justify-center gap-3 text-[#475569] font-semibold"><LoaderCircle size={20} className="animate-spin text-[#2563EB]" /> Loading scan from backend…</div>;
    }
    if (!report) {
      return (
        <div className="mt-8 max-w-xl mx-auto text-center bg-white border border-[#E2E8F0] rounded-2xl p-8 fade-up">
          <span className="mx-auto grid place-items-center w-16 h-16 rounded-2xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]"><Radar size={28} /></span>
          <h1 className="mt-5 text-2xl font-extrabold">Scan for {scan.projectName} is {scan.status === "SCANNING" ? "running" : "waiting"}</h1>
          <p className="mt-2 text-sm text-[#475569]">
            {scan.status === "READY"
              ? <>Key <span className="font-mono">{scan.keyMasked}</span> is READY. Attach the SDK to your app (or run the demo scan) — the handshake triggers real probes and this page turns into the report automatically.</>
              : <>Live probes are running against the target. This page polls the backend and will render the report the moment it seals.</>}
          </p>
          <div className="mt-5 text-left max-w-md mx-auto space-y-2">
            {scan.steps.map((s) => (
              <div key={s.id} className="flex items-center gap-2.5 text-sm">
                {s.status === "done" ? <CircleCheck size={16} className="text-emerald-500" /> : s.status === "running" ? <LoaderCircle size={16} className="animate-spin text-[#2563EB]" /> : <span className="w-4 h-4 rounded-full border border-[#E2E8F0] inline-block" />}
                <span className={s.status === "pending" ? "text-[#94A3B8]" : "text-[#0F172A] font-medium"}>{s.label}</span>
              </div>
            ))}
          </div>
          <button onClick={() => go("/dashboard")} className="mt-6 inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-6 py-3 rounded-xl"><Play size={16} /> Open Dashboard Monitor</button>
        </div>
      );
    }

    const verdict = report.securityScore >= 80 ? "Passing" : report.securityScore >= 60 ? "Needs Attention" : "Critical Risk";
    const verdictTone = report.securityScore >= 80 ? "text-emerald-600" : report.securityScore >= 60 ? "text-amber-600" : "text-red-600";
    return (
      <>
        <div className="mt-3 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center gap-6">
          <div className="flex items-center gap-5 flex-1 min-w-0">
            <ScoreGauge score={report.securityScore} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl sm:text-2xl font-extrabold tracking-tight truncate">{scan.projectName}</h1>
                <StatusPill tone="red"><Flame size={11} /> Key Burned &amp; Expired</StatusPill>
              </div>
              <p className="mt-1 text-sm text-[#475569]">AI Security Report · {formatDate(report.createdAt)} · target <span className="font-mono">{report.targetUrl}</span></p>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#94A3B8]">
                <span>key: {scan.keyMasked}</span><span>{report.discoveredEndpoints.length} routes</span><span>{report.checksRun} check groups run</span><span>AI: {report.aiProvider}</span>
                {report.attackCoverage && <span className="text-red-500 font-bold">120-attack suite: {report.attackCoverage.active + report.attackCoverage.passive} auto-probed · {report.attackCoverage.confirmed} technique(s) confirmed · {report.attackCoverage.manual} manual-only</span>}
              </div>
              <div className={`mt-2.5 text-sm font-bold ${verdictTone}`}>Overall score {report.securityScore} / 100 — {verdict}</div>
              {findings.length > 0 && (
                <div className="mt-2 flex items-center gap-2 text-xs text-[#475569]">
                  <span className="font-semibold">Remediation:</span>
                  <span className="flex-1 max-w-[180px] h-2 rounded-full bg-[#F1F5F9] overflow-hidden"><span className="block h-full bg-emerald-500 transition-all" style={{ width: `${(fixed.size / findings.length) * 100}%` }} /></span>
                  <span className="font-mono">{fixed.size}/{findings.length} fixed</span>
                </div>
              )}
            </div>
          </div>
          <div className="flex lg:flex-col gap-2.5 shrink-0 no-print">
            <button onClick={() => { toast("Preparing PDF export…"); setTimeout(() => window.print(), 350); }} className="flex-1 lg:flex-none inline-flex items-center justify-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-sm font-semibold px-5 py-3 rounded-xl transition-colors"><Download size={16} /> {t('rep_export')}</button>
            <button disabled={!!verifyKeyId} onClick={() => void startVerify()} className="flex-1 lg:flex-none inline-flex items-center justify-center gap-2 bg-white border border-emerald-300 text-emerald-700 hover:bg-emerald-50 disabled:opacity-40 text-sm font-semibold px-5 py-3 rounded-xl transition-colors"><RotateCcw size={15} /> {verifyKeyId ? t('rep_verify_running') : t('rep_verify')}</button>
            <button onClick={openPrModal} className="flex-1 lg:flex-none inline-flex items-center justify-center gap-2 bg-[#0F172A] hover:bg-[#1E293B] text-white text-sm font-semibold px-5 py-3 rounded-xl transition-colors"><GitPullRequest size={15} /> {t('rep_pr')}</button>
            <CopyBtn text={window.location.href} label={t('rep_copylink')} toast={toast} />
            <div className="flex flex-col items-start gap-1.5 pt-1">
              <span className="text-[10px] font-bold tracking-widest text-[#94A3B8]">{t('rep_badge_label')}</span>
              <img src={`${api.base}/api/badge/${keyId}.svg`} alt="Verified Secure by DebugHunter AI badge" className="rounded-md border border-[#E2E8F0]" />
              <CopyBtn text={`[![Verified Secure by DebugHunter AI](${api.base}/api/badge/${keyId}.svg)](${window.location.origin}/report/${keyId})`} label={t('rep_copy_badge')} toast={toast} />
            </div>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-2 lg:grid-cols-5 gap-4">
          {[
            { label: t('m_critical'), sev: "CRITICAL" as Severity, n: counts.CRITICAL, icon: ShieldAlert, cls: "bg-red-50 border-red-200 text-red-600", bar: "bg-red-500" },
            { label: t('m_high'), sev: "HIGH" as Severity, n: counts.HIGH, icon: TriangleAlert, cls: "bg-orange-50 border-orange-200 text-orange-600", bar: "bg-orange-500" },
            { label: t('m_medium'), sev: "MEDIUM" as Severity, n: counts.MEDIUM, icon: Gauge, cls: "bg-yellow-50 border-yellow-200 text-yellow-700", bar: "bg-yellow-500" },
            { label: t('m_low'), sev: "LOW" as Severity, n: counts.LOW, icon: CircleCheck, cls: "bg-sky-50 border-sky-200 text-sky-600", bar: "bg-sky-500" },
            { label: t('m_passed'), sev: null as Severity | null, n: report.passedChecks.length, icon: CircleCheck, cls: "bg-emerald-50 border-emerald-200 text-emerald-600", bar: "bg-emerald-500" },
          ].map((m) => (
            <button key={m.label} onClick={() => { if (m.sev) setFilter(m.sev); else setShowPassed((v) => !v); }} className="text-left bg-white border border-[#E2E8F0] rounded-2xl p-4 sm:p-5 hover:border-slate-300 transition-colors">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold tracking-wide uppercase text-[#475569]">{m.label}</span>
                <span className={`grid place-items-center w-8 h-8 rounded-lg border ${m.cls}`}><m.icon size={16} /></span>
              </div>
              <div className="mt-2 text-3xl font-extrabold">{m.n}</div>
              <div className="mt-2 h-1.5 rounded-full bg-[#F1F5F9] overflow-hidden"><div className={`h-full ${m.bar} rounded-full`} style={{ width: `${Math.min(100, m.n * 12)}%` }} /></div>
            </button>
          ))}
        </div>

        {report.discoveredEndpoints.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center gap-1.5">
            <span className="text-xs font-bold text-[#475569] mr-1">DISCOVERED ENDPOINTS ({report.discoveredEndpoints.length}):</span>
            {report.discoveredEndpoints.slice(0, 14).map((r, i) => (
              <span key={i} className="font-mono text-[11px] bg-white border border-[#E2E8F0] rounded-md px-2 py-1 text-[#475569]">{r.method} {r.path}</span>
            ))}
            {report.discoveredEndpoints.length > 14 && <span className="font-mono text-[11px] text-[#94A3B8]">+{report.discoveredEndpoints.length - 14} more</span>}
          </div>
        )}

        {(report.executiveSummary || (report.attackChain && report.attackChain.length > 0)) && (
          <div className="mt-5 grid lg:grid-cols-2 gap-4">
            {report.executiveSummary && (
              <section className="rounded-2xl border border-[#BFDBFE] bg-[#EFF6FF] p-5">
                <h3 className="font-bold flex items-center gap-2 text-[#1D4ED8]"><Sparkles size={17} /> {t('rep_summary')}</h3>
                <p className="mt-2 text-sm leading-relaxed text-[#334155]">{report.executiveSummary}</p>
                {report.remediationOrder && report.remediationOrder.length > 0 && (
                  <div className="mt-3">
                    <div className="text-[11px] font-bold tracking-widest uppercase text-[#1D4ED8]">{t('rep_fix_order')}</div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {report.remediationOrder.map((ref, i) => {
                        const v = findings.find((f) => f.ref === ref);
                        if (!v) return null;
                        return (
                          <button key={ref} onClick={() => { setSelectedRef(ref); setFixTab("patch"); }} className="inline-flex items-center gap-1.5 text-[11px] font-semibold bg-white border border-[#BFDBFE] text-[#1D4ED8] px-2.5 py-1 rounded-full hover:bg-[#2563EB] hover:text-white transition-colors">
                            <span className="font-mono">{i + 1}.</span> {v.endpoint}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </section>
            )}
            {report.attackChain && report.attackChain.length > 0 && (
              <section className="rounded-2xl border border-red-200 bg-red-50/50 p-5">
                <h3 className="font-bold flex items-center gap-2 text-red-600"><Bug size={17} /> {t('rep_chain')}</h3>
                <ol className="mt-3 space-y-2.5">
                  {report.attackChain.map((step, i) => (
                    <li key={i} className="flex gap-2.5 text-sm text-[#334155] leading-relaxed">
                      <span className="grid place-items-center w-6 h-6 rounded-full bg-red-500 text-white text-[11px] font-bold shrink-0 mt-0.5">{i + 1}</span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
              </section>
            )}
          </div>
        )}

        {verifyKeyId && (
          <section className="mt-5 rounded-2xl border border-emerald-200 bg-emerald-50/60 p-5 fade-up no-print">
            <h3 className="font-bold flex items-center gap-2 text-emerald-700"><RotateCcw size={17} /> Verify Fix — targeted re-scan</h3>
            {!verifyReport && !verifyScan?.error && <p className="mt-2 text-sm text-[#475569] flex items-center gap-2"><LoaderCircle size={15} className="animate-spin text-emerald-600" /> Re-probing only the originally failed checks…</p>}
            {verifyScan?.error && <p className="mt-2 text-sm text-red-600">Verify scan could not run: {verifyScan.error} <span className="text-[#475569]">(target unreachable from the server — run your app with the verify key via the SDK instead).</span></p>}
            {verifyComparison && (
              <div className="mt-3 grid sm:grid-cols-3 gap-3 text-sm">
                <div className="rounded-xl bg-white border border-emerald-200 p-3.5">
                  <div className="font-bold text-emerald-700">✅ VERIFIED FIXED ({verifyComparison.fixed.length})</div>
                  {verifyComparison.fixed.length === 0 && <p className="text-[#94A3B8] mt-1">None yet</p>}
                  {verifyComparison.fixed.map((v) => <div key={v.ref} className="mt-1 font-mono text-xs text-[#334155]">{v.method} {v.endpoint}</div>)}
                </div>
                <div className="rounded-xl bg-white border border-red-200 p-3.5">
                  <div className="font-bold text-red-600">❌ STILL PRESENT ({verifyComparison.still.length})</div>
                  {verifyComparison.still.length === 0 && <p className="text-[#94A3B8] mt-1">None — all clear!</p>}
                  {verifyComparison.still.map((v) => <div key={v.ref} className="mt-1 font-mono text-xs text-[#334155]">{v.method} {v.endpoint}</div>)}
                </div>
                <div className="rounded-xl bg-white border border-amber-200 p-3.5">
                  <div className="font-bold text-amber-600">🆕 NEW ({verifyComparison.added.length})</div>
                  {verifyComparison.added.length === 0 && <p className="text-[#94A3B8] mt-1">None</p>}
                  {verifyComparison.added.map((v) => <div key={v.ref} className="mt-1 font-mono text-xs text-[#334155]">{v.method} {v.endpoint}</div>)}
                </div>
              </div>
            )}
            {verifyReport && <button onClick={() => go(`/report/${verifyKeyId}`)} className="mt-3 inline-flex items-center gap-1.5 text-sm font-semibold text-[#2563EB] hover:text-[#1D4ED8]">Open verify report <ArrowRight size={15} /></button>}
          </section>
        )}

        {showPr && (
          <div className="fixed inset-0 z-[70] bg-slate-900/50 grid place-items-center p-4 no-print" role="dialog" aria-label="Create GitHub fix PR">
            <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto thin-scroll bg-white rounded-2xl border border-[#E2E8F0] p-6 fade-up">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h3 className="text-lg font-extrabold flex items-center gap-2"><GitPullRequest size={19} className="text-[#2563EB]" /> Create Fix PR on GitHub</h3>
                  <p className="text-sm text-[#475569] mt-1">Backend creates a real branch + pull request containing the AI fix files below. Review before merging. Your token is used only for this request and is never stored.</p>
                </div>
                <button onClick={() => setShowPr(false)} className="p-1.5 text-[#94A3B8] hover:text-black" aria-label="Close"><X size={18} /></button>
              </div>
              <div className="mt-4 grid gap-3">
                <label className="block">
                  <span className="text-xs font-bold">REPOSITORY (owner/name)</span>
                  <input value={prRepo} onChange={(e) => setPrRepo(e.target.value)} placeholder="yourname/your-app-repo" className="mt-1 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-2.5 outline-none focus:border-[#2563EB] focus:bg-white" />
                </label>
                <label className="block">
                  <span className="text-xs font-bold">GITHUB TOKEN (ixtiyoriy — GitHub bilan kirgan bo‘lsangiz bo‘sh qoldiring, saqlangan token ishlatiladi)</span>
                  <input type="password" value={prToken} onChange={(e) => setPrToken(e.target.value)} placeholder="github_pat_… (or empty if connected via GitHub)" className="mt-1 w-full font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-2.5 outline-none focus:border-[#2563EB] focus:bg-white" />
                </label>
                <div className="space-y-3">
                  <div className="text-xs font-bold">FILES TO INCLUDE IN PR</div>
                  {prFiles.map((f, i) => (
                    <div key={i} className="rounded-xl border border-[#E2E8F0] p-3">
                      <input value={f.path} onChange={(e) => setPrFiles((prev) => prev.map((x, j) => (j === i ? { ...x, path: e.target.value } : x)))} className="w-full font-mono text-[12px] bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-2.5 py-1.5 outline-none focus:border-[#2563EB]" />
                      <textarea value={f.content} onChange={(e) => setPrFiles((prev) => prev.map((x, j) => (j === i ? { ...x, content: e.target.value } : x)))} rows={5} className="mt-2 w-full font-mono text-[11px] bg-white border border-[#E2E8F0] rounded-lg px-2.5 py-2 outline-none focus:border-[#2563EB]" />
                    </div>
                  ))}
                </div>
                {prError && <div className="rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm px-3.5 py-2.5">{prError}</div>}
                {prResult && <div className="rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-700 text-sm px-3.5 py-2.5">PR created: <a href={prResult} target="_blank" rel="noreferrer" className="font-semibold underline break-all">{prResult}</a></div>}
                <div className="flex gap-2.5">
                  <button onClick={() => setShowPr(false)} className="flex-1 bg-white border border-[#E2E8F0] font-semibold text-sm px-4 py-3 rounded-xl hover:border-slate-300">Cancel</button>
                  <button disabled={prBusy || !prRepo.trim()} onClick={() => void submitPr()} className="flex-1 inline-flex items-center justify-center gap-2 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 text-white font-semibold text-sm px-4 py-3 rounded-xl">
                    {prBusy ? <LoaderCircle size={15} className="animate-spin" /> : <GitPullRequest size={15} />} Create PR
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {findings.length === 0 ? (
          <div className="mt-5 bg-white border border-emerald-200 rounded-2xl p-8 text-center fade-up">
            <CircleCheck size={36} className="mx-auto text-emerald-500" />
            <h2 className="mt-3 text-xl font-extrabold">No vulnerabilities detected</h2>
            <p className="mt-1.5 text-sm text-[#475569] max-w-md mx-auto">All {report.checksRun} check groups passed against {report.targetUrl}. {demoFindings.length > 0 ? `No real vulnerabilities found — ${demoFindings.length} intentional demo/fixture finding(s) are listed below and excluded from the score.` : report.aiProvider.includes("static") ? "Static source audit found no issues in the scanned code." : "The probed app held up — nice work."} (Score {report.securityScore}/100.)</p>
          </div>
        ) : (
          <div className="mt-5 grid lg:grid-cols-[380px_1fr] gap-5 items-start pb-4">
            <section className="bg-white border border-[#E2E8F0] rounded-2xl overflow-hidden lg:sticky lg:top-[84px]">
              <div className="p-4 border-b border-[#E2E8F0]">
                <h2 className="font-bold flex items-center gap-2"><ListChecks size={17} className="text-[#2563EB]" /> {t('rep_explorer')}</h2>
                <div className="mt-3 flex flex-wrap gap-1.5" role="tablist" aria-label="Filter by severity">
                  {(["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((f) => {
                    const n = f === "All" ? findings.length : counts[f as Severity];
                    return (
                      <button key={f} role="tab" aria-selected={filter === f} onClick={() => setFilter(f)} className={`text-xs font-bold px-3 py-1.5 rounded-full border transition-colors ${filter === f ? "bg-[#2563EB] text-white border-[#2563EB]" : "bg-white text-[#475569] border-[#E2E8F0] hover:border-slate-300"}`}>
                        {f === "All" ? "All" : f[0] + f.slice(1).toLowerCase()} <span className={filter === f ? "text-white/70" : "text-[#94A3B8]"}>({n})</span>
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="max-h-[560px] overflow-y-auto thin-scroll">
                {filtered.length === 0 && <p className="p-5 text-sm text-[#94A3B8]">No findings at this severity in this scan.</p>}
                {filtered.map((v) => {
                  const s = severityStyles[v.severity];
                  const active = selected?.ref === v.ref;
                  const isFixed = fixed.has(v.ref);
                  return (
                    <button key={v.ref} onClick={() => { setSelectedRef(v.ref); setFixTab("patch"); }} className={`w-full text-left px-4 py-3.5 border-b border-[#F1F5F9] border-l-4 last:border-b-0 transition-colors ${s.border} ${active ? "bg-[#EFF6FF]" : "hover:bg-[#F8FAFC]"}`}>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className={`text-[10px] font-extrabold tracking-wide px-1.5 py-0.5 rounded border ${s.badge}`}>[{v.severity}]</span>
                        {v.confidence === "potential" && <span className="text-[9px] font-extrabold tracking-wide px-1.5 py-0.5 rounded border bg-amber-50 border-amber-200 text-amber-700" title="Static code pattern — not verified by a live HTTP exploit">STATIC</span>}
                        {v.confidence === "confirmed" && <span className="text-[9px] font-extrabold tracking-wide px-1.5 py-0.5 rounded border bg-emerald-50 border-emerald-200 text-emerald-700" title="Confirmed by a live HTTP probe">LIVE</span>}
                        {v.attackId !== undefined && <span className="text-[9px] font-extrabold tracking-wide px-1.5 py-0.5 rounded border bg-red-50 border-red-200 text-red-600 font-mono" title="120-technique attack catalog — this technique was probed live and confirmed">#{v.attackId} ATTACK</span>}
                        <span className="font-mono text-[11px] text-[#94A3B8]">{v.method} {v.endpoint}</span>
                        {isFixed && <span className="inline-flex items-center gap-1 text-[10px] font-bold text-emerald-600 bg-emerald-50 border border-emerald-200 px-1.5 py-0.5 rounded"><Check size={10} strokeWidth={3} /> FIXED</span>}
                      </div>
                      <div className={`mt-1.5 text-sm font-semibold leading-snug ${isFixed ? "line-through text-[#94A3B8]" : "text-[#0F172A]"}`}>{v.title}</div>
                      <div className="mt-1 text-xs text-[#94A3B8] font-mono">{v.cwe} · {[v.evidence.statusCodes.join(", ")].filter(Boolean).join("")} · evidence attached</div>
                    </button>
                  );
                })}
              </div>
            </section>

            {selected && (
              <section key={selected.ref} className="bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6 fade-up min-w-0">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`text-[11px] font-extrabold tracking-wide px-2 py-1 rounded-md border ${severityStyles[selected.severity].badge}`}>[{selected.severity}]</span>
                      {selected.confidence === "potential" && <span className="text-[10px] font-extrabold tracking-wide px-2 py-1 rounded-md border bg-amber-50 border-amber-200 text-amber-700" title="Static code pattern — not verified by a live HTTP exploit">STATIC · not exploit-verified</span>}
                      {selected.confidence === "confirmed" && <span className="text-[10px] font-extrabold tracking-wide px-2 py-1 rounded-md border bg-emerald-50 border-emerald-200 text-emerald-700" title="Confirmed by a live HTTP probe">LIVE PROBE</span>}
                      {selected.attackId !== undefined && <span className="text-[10px] font-extrabold tracking-wide px-2 py-1 rounded-md border bg-red-50 border-red-200 text-red-600 font-mono" title="120-technique attack catalog technique confirmed by a live canary/differential probe">#{selected.attackId} / 120 ATTACK</span>}
                      <span className="font-mono text-xs font-semibold text-[#2563EB] bg-[#EFF6FF] border border-[#BFDBFE] px-2 py-1 rounded-md">{selected.method} {selected.endpoint}</span>
                      <span className="font-mono text-xs text-[#94A3B8]">{selected.cwe}</span>
                    </div>
                    <h2 className="mt-3 text-xl sm:text-2xl font-extrabold tracking-tight leading-snug">{selected.title}</h2>
                  </div>
                  <button onClick={() => toggleFixed(selected.ref)} className={`no-print shrink-0 inline-flex items-center gap-2 text-sm font-semibold px-4 py-2.5 rounded-xl border transition-colors ${fixed.has(selected.ref) ? "bg-emerald-600 border-emerald-600 text-white hover:bg-emerald-700" : "bg-white border-[#E2E8F0] hover:border-emerald-400 text-[#0F172A]"}`}>
                    {fixed.has(selected.ref) ? <><Check size={15} strokeWidth={3} /> Marked Fixed</> : <><CircleCheck size={15} /> Mark as Fixed</>}
                  </button>
                </div>

                <div className="mt-6">
                  <h3 className="text-sm font-bold flex items-center gap-2"><Bug size={16} className="text-red-500" /> {t('rep_attack')}</h3>
                  <p className="mt-2 text-[15px] leading-relaxed text-[#334155]">{selected.attackVector}</p>
                  <div className="mt-3">
                    <CodeBlock tone="dark" title={`evidence · ${selected.method} ${selected.endpoint} → ${selected.evidence.statusCodes.join(", ") || "—"}`} code={[
                      selected.evidence.payload ? `REQUEST\n${selected.evidence.payload}` : null,
                      selected.evidence.responseSnippet ? `RESPONSE\n${selected.evidence.responseSnippet}` : null,
                      selected.evidence.detail,
                    ].filter(Boolean).join("\n\n")} />
                  </div>
                </div>

                <div className="mt-5 rounded-xl border border-[#BFDBFE] bg-[#EFF6FF] p-4">
                  <h3 className="text-sm font-bold flex items-center gap-2 text-[#1D4ED8]"><ShieldAlert size={16} /> {t('rep_impact')}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#334155]">{selected.businessImpact}</p>
                </div>

                <div className="mt-6">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-bold flex items-center gap-2"><Sparkles size={16} className="text-[#2563EB]" /> {t('rep_fix')}</h3>
                    <div className="flex items-center gap-1.5 no-print" role="tablist" aria-label="Code view">
                      <button role="tab" aria-selected={fixTab === "patch"} onClick={() => setFixTab("patch")} className={`text-xs font-bold px-3 py-1.5 rounded-lg border transition-colors ${fixTab === "patch" ? "bg-emerald-600 text-white border-emerald-600" : "bg-white text-[#475569] border-[#E2E8F0] hover:border-slate-300"}`}>{t('rep_patched')}</button>
                      <button role="tab" aria-selected={fixTab === "vuln"} onClick={() => setFixTab("vuln")} className={`text-xs font-bold px-3 py-1.5 rounded-lg border transition-colors ${fixTab === "vuln" ? "bg-red-600 text-white border-red-600" : "bg-white text-[#475569] border-[#E2E8F0] hover:border-slate-300"}`}>{t('rep_vulncode')}</button>
                    </div>
                  </div>
                  <div className="mt-3">
                    {fixTab === "patch" ? <DiffBlock variant="patch" code={selected.patchedCode} /> : <DiffBlock variant="vuln" code={selected.vulnerableCodeExample} />}
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2.5 no-print">
                    <button onClick={async () => { await copyText(selected.patchedCode); toast("Patch copied — paste it into your app"); }} className="inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-sm font-semibold px-4 py-2.5 rounded-xl transition-colors"><Code size={15} /> {t('rep_copyfix')}</button>
                    <CopyBtn text={selected.vulnerableCodeExample} label="Copy vulnerable code" toast={toast} />
                    <span className="text-xs text-[#94A3B8] font-mono">generated by {report.aiProvider} · apply patch, then re-scan with a fresh key</span>
                  </div>
                </div>
              </section>
            )}
          </div>
        )}

        {demoFindings.length > 0 && (
          <section className="mt-5 bg-white border border-dashed border-[#CBD5E1] rounded-2xl p-5 sm:p-6">
            <h2 className="font-bold flex items-center gap-2 text-[#475569]"><FlaskConical size={17} className="text-[#2563EB]" /> Ataylab zaif demo/fixture topilmalari <span className="font-mono text-sm text-[#94A3B8]">({demoFindings.length})</span></h2>
            <p className="mt-1.5 text-sm text-[#475569] leading-relaxed">Bu topilmalar repo ichidagi ataylab zaif qilib yozilgan demo/fixture fayllaridan (masalan <span className="font-mono text-xs">demo-vulnerable-app/</span>). Ular haqiqiy xavf emas — ballga qo'shilmadi va remediation ro'yxatiga kiritilmadi, faqat shaffoflik uchun ko'rsatilgan.</p>
            <ul className="mt-3 space-y-2">
              {demoFindings.map((v) => (
                <li key={v.ref} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className={`text-[10px] font-extrabold tracking-wide px-1.5 py-0.5 rounded border ${severityStyles[v.severity].badge}`}>[{v.severity}]</span>
                  <span className="font-semibold text-[#334155]">{v.title}</span>
                  <span className="font-mono text-[11px] text-[#94A3B8]">{v.method} {v.endpoint}</span>
                </li>
              ))}
            </ul>
          </section>
        )}

        <section className="mt-5 bg-white border border-[#E2E8F0] rounded-2xl overflow-hidden">
          <button onClick={() => setShowPassed((v) => !v)} className="w-full flex items-center justify-between px-5 sm:px-6 py-4 text-left" aria-expanded={showPassed}>
            <span className="font-bold flex items-center gap-2"><CircleCheck size={18} className="text-emerald-500" /> Passed Checks <span className="font-mono text-sm text-[#94A3B8]">({report.passedChecks.length} passed · {report.checksRun} check groups run)</span></span>
            <ChevronDown size={18} className={`text-[#94A3B8] transition-transform ${showPassed ? "rotate-180" : ""}`} />
          </button>
          {showPassed && (
            <div className="px-5 sm:px-6 pb-5 grid sm:grid-cols-2 gap-x-8 gap-y-2.5 fade-up">
              {report.passedChecks.length === 0 && <p className="text-sm text-[#94A3B8]">No passed checks recorded for this scan.</p>}
              {report.passedChecks.map((c, i) => (
                <div key={i} className="flex items-start gap-2 text-sm text-[#334155]"><CircleCheck size={15} className="text-emerald-500 shrink-0 mt-0.5" />{c}</div>
              ))}
            </div>
          )}
        </section>

        <div className="mt-5 flex flex-col sm:flex-row items-center justify-between gap-3 pb-8">
          <p className="text-xs text-[#94A3B8] font-mono break-all">report {report.id} · key {scan.keyMasked} burned · target {report.targetUrl} · stored in SQLite</p>
          <button onClick={() => go("/dashboard")} className="no-print inline-flex items-center gap-2 bg-[#0F172A] hover:bg-[#1E293B] text-white text-sm font-semibold px-5 py-3 rounded-xl transition-colors"><RotateCcw size={15} /> {t('rep_rerun')}</button>
        </div>
      </>
    );
  }

  if (!user) return null;
  return header;
}

/* ------------------------------ docs ------------------------------ */
const FAQS = [
  { q: "How does the automatic key expiration work?", a: "Keys are minted by POST /api/keys/generate with status READY and stored in SQLite. The SDK handshake (x-debughunter-key header) validates the key and instantly locks it to SCANNING so it cannot be reused concurrently. The moment the report is saved, the backend sets EXPIRED + usedAt. Any later handshake with that key gets 403 'API Key invalid or already expired' — forever." },
  { q: "Does DebugHunter upload my source code?", a: "No. The SDK is a lightweight in-process middleware. It extracts your live Express route table (app._router.stack) and sends only { baseUrl, routes } to the backend. All probe payloads are generated by the scanner engine. Findings include realistic vulnerable/patched examples, plus Gemini-written fixes based on the real evidence." },
  { q: "Which AI model generates the patches?", a: "Google Gemini via @google/genai (gemini-2.5-flash) with a strict AppSec system prompt and JSON output, when GEMINI_API_KEY (or GOOGLE_API_KEY) is set in the backend environment. Without a key, a deterministic local analyst generates the same structured report from the real probe evidence — the UI labels which engine produced your report." },
  { q: "Is it safe to run against staging or production?", a: "Probes use invalid credentials and error-triggering payloads only — the rate-limit test sends wrong passwords, the access test sends no credentials, the injection test sends quote payloads to GET routes and verifies leakage. Most teams run the bundled demo app or staging first. The demo app (port 4001+) exists precisely so you can watch real attacks land safely." },
  { q: "What happens after I get a report?", a: "Each finding ships with the exact probe replay (method, path, payload, status codes, response snippet) and a copy-paste patch. Apply the fixes, mint a fresh one-time key, and re-scan to verify. Old reports and burned keys stay in GET /api/keys forever." },
];

function Docs({ go, toast, user, onLogout }: { go: (p: string) => void; toast: (m: string) => void; user?: { email: string } | null; onLogout?: () => void }) {
  const [tab, setTab] = useState(DOC_TABS[0].id);
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const active = DOC_TABS.find((t) => t.id === tab) ?? DOC_TABS[0];
  return (
    <div className="bg-white min-h-screen">
      <TopNav go={go} goAnchor={(id) => { go("/"); setTimeout(() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth" }), 80); }} toast={toast} user={user} onLogout={onLogout} />
      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-10 sm:py-14">
        <div className="inline-flex items-center gap-1.5 text-[11px] font-bold tracking-[0.14em] uppercase text-[#2563EB] bg-[#EFF6FF] border border-[#BFDBFE] px-3 py-1 rounded-full"><BookOpen size={12} /> {t('nav_docs')}</div>
        <h1 className="mt-4 text-3xl sm:text-4xl font-extrabold tracking-tight">{t('docs_title')}</h1>
        <p className="mt-3 text-lg text-[#475569] max-w-2xl leading-relaxed">Mint a key from the backend, paste it into the middleware, run your app. The SDK handshakes automatically — real probes run against your live endpoints, and the key destroys itself when the report seals.</p>

        <section className="mt-8 border border-[#E2E8F0] rounded-2xl overflow-hidden">
          <div className="flex overflow-x-auto thin-scroll bg-[#F8FAFC] border-b border-[#E2E8F0]" role="tablist" aria-label="Framework setup">
            {DOC_TABS.map((t) => (
              <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)} className={`whitespace-nowrap text-sm font-bold px-5 py-3.5 border-b-2 -mb-px transition-colors ${tab === t.id ? "border-[#2563EB] text-[#2563EB] bg-white" : "border-transparent text-[#475569] hover:text-[#0F172A]"}`}>{t.label}</button>
            ))}
          </div>
          <div className="p-5 sm:p-6" key={active.id}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-sm font-semibold bg-[#0B1220] text-emerald-300 px-3.5 py-2 rounded-lg">$ {active.install}</span>
              <CopyBtn text={`${active.install}\n${active.code}`} label="Copy full setup" toast={toast} />
            </div>
            <div className="mt-4">
              <CodeBlock tone="dark" title={`${active.label} — replace the key with yours`} code={active.code} />
            </div>
            <ol className="mt-5 grid sm:grid-cols-3 gap-3 text-sm">
              {["Start the backend: npm run server (port 4000).", "Mint a key in the dashboard or via POST /api/keys/generate.", "Run your app — handshake, real probes, AI report & key-burn happen automatically."].map((s, i) => (
                <li key={s} className="flex gap-2.5 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] px-3.5 py-3"><span className="grid place-items-center w-6 h-6 rounded-full bg-[#2563EB] text-white text-xs font-bold shrink-0">{i + 1}</span><span className="text-[#334155] leading-snug">{s}</span></li>
              ))}
            </ol>
          </div>
        </section>

        <div className="mt-6 grid md:grid-cols-3 gap-5">
          {[
            { icon: EyeOff, title: "How we protect your privacy", body: "Runtime-only instrumentation. The SDK sends your route table and baseUrl — no source code, no .env files, no database contents ever leave your machine. Probes are synthetic HTTP requests with invalid credentials." },
            { icon: Flame, title: "How key expiration works", body: "READY → SCANNING (locked at handshake) → EXPIRED (burned when the report saves to SQLite). Reuse at any later stage returns 403 immediately. There is nothing left to leak or rotate." },
            { icon: FlaskConical, title: "The sandbox guarantee", body: "Rate-limit probes use wrong passwords, access probes send no credentials, injection probes use error-triggering quotes. Try it risk-free against the bundled vulnerable demo app before pointing it at staging." },
          ].map((c) => (
            <div key={c.title} className="border border-[#E2E8F0] rounded-2xl p-6">
              <span className="grid place-items-center w-11 h-11 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]"><c.icon size={20} /></span>
              <h3 className="mt-4 font-bold">{c.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-[#475569]">{c.body}</p>
            </div>
          ))}
        </div>

        <section className="mt-6 border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
          <h3 className="font-bold flex items-center gap-2"><KeyRound size={17} className="text-[#2563EB]" /> {t('docs_lifecycle')}</h3>
          <div className="mt-5 grid sm:grid-cols-4 gap-3">
            {[
              { icon: KeyRound, t: "READY", d: "Minted by backend", mono: "POST /api/keys/generate" },
              { icon: Code, t: "SCANNING", d: "Locked at handshake", mono: "x-debughunter-key ✓" },
              { icon: Radar, t: "Probing", d: "Real HTTP attacks", mono: "15 logins · SQLi · IDOR" },
              { icon: Flame, t: "EXPIRED", d: "Burned + usedAt set", mono: "403 forever after" },
            ].map((s, i, arr) => (
              <div key={s.t} className="relative rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] p-4">
                <s.icon size={18} className={i === arr.length - 1 ? "text-red-500" : "text-[#2563EB]"} />
                <div className="mt-2 font-bold text-sm">{s.t}</div>
                <div className="text-xs text-[#475569]">{s.d}</div>
                <div className="mt-2 font-mono text-[11px] text-[#94A3B8] truncate">{s.mono}</div>
                {i < arr.length - 1 && <ArrowRight size={16} className="hidden sm:block absolute -right-[13px] top-1/2 -translate-y-1/2 text-slate-300 z-10" />}
              </div>
            ))}
          </div>
        </section>

        <section className="mt-10 max-w-3xl">
          <h2 className="text-2xl font-extrabold tracking-tight">{t('docs_faq')}</h2>
          <div className="mt-4 divide-y divide-[#E2E8F0] border border-[#E2E8F0] rounded-2xl overflow-hidden">
            {FAQS.map((f, i) => (
              <div key={f.q}>
                <button onClick={() => setOpenFaq(openFaq === i ? null : i)} className="w-full flex items-center justify-between gap-3 px-5 py-4 text-left font-semibold text-[15px] hover:bg-[#F8FAFC]" aria-expanded={openFaq === i}>
                  {f.q}
                  <ChevronDown size={17} className={`text-[#94A3B8] shrink-0 transition-transform ${openFaq === i ? "rotate-180" : ""}`} />
                </button>
                {openFaq === i && <p className="px-5 pb-5 text-sm leading-relaxed text-[#475569] fade-up">{f.a}</p>}
              </div>
            ))}
          </div>
        </section>

        <div className="mt-10 rounded-2xl bg-[#0F172A] text-white p-6 sm:p-8 flex flex-col sm:flex-row items-start sm:items-center gap-4">
          <div className="flex-1">
            <div className="text-lg font-bold">Ready to break your own app first?</div>
            <p className="text-sm text-slate-400 mt-1">Mint a one-time key in the dashboard, or one-click run the demo scan.</p>
          </div>
          <button onClick={() => go("/dashboard")} className="inline-flex items-center gap-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold text-sm px-5 py-3 rounded-xl shrink-0">Generate Audit Key <ArrowRight size={15} /></button>
        </div>
      </main>
    </div>
  );
}

/* ------------------------------ app ------------------------------ */
// Turns the server's ownership refusal into a clear next step instead of a raw API message.
function scanStartError(e: unknown, fallback: string): string {
  const msg = e instanceof Error ? e.message : "";
  if (/not verified for your account|no longer own/i.test(msg)) {
    return "Bu sayt hali sizga tasdiqlanmagan. «Tekshiruv» bo'limida domenni «Domenlarim»ga qo'shing va tokenni saytga joylab tasdiqlang.";
  }
  return msg || fallback;
}

export default function App() {
  const [route, setRoute] = useState<Route>(() => {
    const initial = parseRoute();
    // A saved session should not be dropped back on the marketing page after a reload.
    const signedIn = Boolean(getToken() && localStorage.getItem("dh_user"));
    if (signedIn && (initial.name === "landing" || initial.name === "auth")) {
      window.history.replaceState({}, "", "/dashboard");
      return { name: "dashboard" };
    }
    return initial;
  });
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);
  const [user, setUser] = useState<{ id: string; email: string; name: string | null } | null>(() => {
    try { const raw = localStorage.getItem("dh_user"); return raw ? JSON.parse(raw) : null; } catch { return null; }
  });

  const onAuth = useCallback((u: { id: string; email: string; name: string | null }, token: string) => {
    setToken(token);
    try { localStorage.setItem("dh_user", JSON.stringify(u)); } catch { /* noop */ }
    setUser(u);
    window.history.pushState({}, "", "/dashboard");
    setRoute({ name: "dashboard" });
    window.scrollTo({ top: 0 });
  }, []);

  const onLogout = useCallback(() => {
    setToken(null);
    try { localStorage.removeItem("dh_user"); } catch { /* noop */ }
    setUser(null);
    window.history.pushState({}, "", "/");
    setRoute({ name: "landing" });
    window.scrollTo({ top: 0 });
  }, []);

  // OAuth landing (redirects to /dashboard?token=…&gh_token=…): adopt the session.
  // main.tsx already stored the token pre-render and stripped the URL; the
  // sessionStorage flag tells us a landing happened — load the profile now.
  useEffect(() => {
    let adopted = false;
    try { adopted = sessionStorage.getItem("dh_oauth_landing") === "1"; if (adopted) sessionStorage.removeItem("dh_oauth_landing"); } catch { /* noop */ }
    const tk = new URLSearchParams(window.location.search).get("token");
    if (!adopted && !tk) return;
    if (tk) setToken(tk);
    void api.me().then((r) => {
      if (r.user) {
        setUser(r.user);
        try { localStorage.setItem("dh_user", JSON.stringify(r.user)); } catch { /* noop */ }
      } else {
        setToken(null);
      }
      window.history.replaceState({}, "", window.location.pathname);
    }).catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Confirm a restored session with the server. A rejected token is cleared by the api layer (dh:unauthorized).
  useEffect(() => {
    if (!getToken()) return;
    void api.me().then((r) => {
      if (r.user) {
        setUser(r.user);
        try { localStorage.setItem("dh_user", JSON.stringify(r.user)); } catch { /* noop */ }
      } else {
        setToken(null);
        try { localStorage.removeItem("dh_user"); } catch { /* noop */ }
        setUser(null);
      }
    }).catch(() => undefined);
  }, []);

  const [, setLangTick] = useState<Lang>(() => getLang());
  useEffect(() => {
    document.documentElement.lang = getLang();
    const onLang = () => { document.documentElement.lang = getLang(); setLangTick(getLang()); };
    window.addEventListener("dh:lang", onLang);
    return () => window.removeEventListener("dh:lang", onLang);
  }, []);

  useEffect(() => {
    const onUnauth = () => {
      try { localStorage.removeItem("dh_user"); } catch { /* noop */ }
      setUser(null);
      if (parseRoute().name !== "auth" && parseRoute().name !== "landing") {
        window.history.pushState({}, "", "/login");
        setRoute({ name: "auth", authMode: "login" });
      }
    };
    window.addEventListener("dh:unauthorized", onUnauth);
    return () => window.removeEventListener("dh:unauthorized", onUnauth);
  }, []);

  const toast = useCallback((m: string) => {
    setToastMsg(m);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMsg(null), 2800);
  }, []);

  const go = useCallback((path: string) => {
    window.history.pushState({}, "", path);
    setRoute(parseRoute());
    window.scrollTo({ top: 0 });
  }, []);

  const goAnchor = useCallback((id: string) => {
    if (parseRoute().name !== "landing") {
      window.history.pushState({}, "", "/");
      setRoute({ name: "landing" });
      setTimeout(() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth" }), 120);
    } else {
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
    }
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(parseRoute());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const onSampleReport = useCallback(async () => {
    try {
      const keys = await api.listKeys();
      const done = keys.find((k) => k.reportId || k.status === "EXPIRED");
      if (done) { go(`/report/${done.id}`); return; }
      toast("No completed scan yet — generating one takes ~15s in the dashboard");
      go("/dashboard");
    } catch {
      toast("Backend offline — start it with: npm run server");
      go("/dashboard");
    }
  }, [go, toast]);

  return (
    <>
      {route.name === "landing" && <Landing go={go} goAnchor={goAnchor} toast={toast} onSampleReport={() => void onSampleReport()} user={user} onLogout={onLogout} />}
      {route.name === "auth" && <AuthView initialMode={route.authMode ?? "login"} go={go} onAuth={onAuth} />}
      {route.name === "dashboard" && <Dashboard go={go} toast={toast} user={user} />}
      {route.name === "report" && <Report keyId={route.id ?? ""} go={go} toast={toast} user={user} onLogout={onLogout} />}
      {route.name === "docs" && <Docs go={go} toast={toast} user={user} onLogout={onLogout} />}
      <Toast msg={toastMsg} />
    </>
  );
}
