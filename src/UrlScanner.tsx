import { useEffect, useRef, useState } from "react";
import { api, getToken, type DomainView, type UrlFinding, type UrlScanJob } from "./api";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

const SEV_BADGE: Record<string, string> = {
  CRITICAL: "bg-[#FEF2F2] text-[#B91C1C] border-[#FECACA]",
  HIGH: "bg-[#FFF7ED] text-[#C2410C] border-[#FED7AA]",
  MEDIUM: "bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]",
  LOW: "bg-[#F0FDF4] text-[#15803D] border-[#BBF7D0]",
};

const SEV_DOT: Record<string, string> = {
  CRITICAL: "bg-[#DC2626]",
  HIGH: "bg-[#EA580C]",
  MEDIUM: "bg-[#D97706]",
  LOW: "bg-[#16A34A]",
};

const INPUT =
  "flex-1 font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15";

function Step({ n, title, hint }: { n: number; title: string; hint: string }) {
  return (
    <div>
      <div className="flex items-center gap-3">
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#2563EB] text-xs font-bold text-white">{n}</span>
        <h3 className="text-base font-bold text-[#0F172A]">{title}</h3>
      </div>
      <p className="mt-1 pl-10 text-sm text-[#64748B]">{hint}</p>
    </div>
  );
}

function FindingCard({ f }: { f: UrlFinding }) {
  return (
    <article className="rounded-xl border border-[#E2E8F0] bg-white p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded-md border px-2 py-0.5 text-[11px] font-bold ${SEV_BADGE[f.severity] ?? ""}`}>{f.severity}</span>
        <h4 className="text-sm font-semibold text-[#0F172A]">{f.title.split(" — ")[0]}</h4>
        <span className="font-mono text-xs text-[#94A3B8]">{f.cwe}</span>
      </div>
      <p className="mt-2 break-all font-mono text-xs text-[#475569]">
        {f.method} {f.endpoint}
        <span className="text-[#94A3B8]"> · parametr: </span>
        {f.param}
      </p>
      <p className="mt-2 text-sm text-[#334155]">
        <span className="font-semibold text-[#15803D]">Tuzatish: </span>
        {f.fix}
      </p>
      <details className="mt-3">
        <summary className="cursor-pointer select-none text-xs font-semibold text-[#2563EB]">Dalil va payload</summary>
        <div className="mt-2 space-y-2 text-xs text-[#475569]">
          <div>
            <span className="font-semibold">Payload:</span>
            <code className="mt-1 block break-all rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-1.5 font-mono text-[11px]">{f.payload}</code>
          </div>
          <p>
            <span className="font-semibold">Dalil:</span> {f.evidence}
          </p>
        </div>
      </details>
    </article>
  );
}

export function UrlScanner({ request, onRequestHandled }: { request?: { url: string; seq: number } | null; onRequestHandled?: () => void }) {
  const [url, setUrl] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [job, setJob] = useState<UrlScanJob | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [domains, setDomains] = useState<DomainView[]>([]);
  const [newHost, setNewHost] = useState("");
  const [domainMsg, setDomainMsg] = useState<string | null>(null);
  const [tokenHint, setTokenHint] = useState<{ url: string; content: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);

  const loadDomains = async () => {
    try { setDomains((await api.domains()).domains); } catch { /* not signed in: the list stays empty */ }
  };
  useEffect(() => { void loadDomains(); }, []);

  // Poll the scan every 2 s while it is queued or running.
  useEffect(() => {
    if (!job || (job.status !== "QUEUED" && job.status !== "RUNNING")) return;
    timer.current = window.setTimeout(async () => {
      try {
        setJob(await api.urlScanStatus(job.id));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    }, 2000);
    return () => { if (timer.current) window.clearTimeout(timer.current); };
  }, [job]);

  const addDomain = async () => {
    setDomainMsg(null);
    setTokenHint(null);
    if (!newHost.trim()) { setDomainMsg("Avval domen kiriting, masalan app.example.com"); return; }
    try {
      const d = await api.addDomain(newHost.trim());
      setNewHost("");
      setTokenHint({ url: d.verifyUrl, content: d.fileContent });
      await loadDomains();
    } catch (e) {
      setDomainMsg(e instanceof Error ? e.message : "Domen qo'shilmadi");
    }
  };

  const verifyDomain = async (id: string) => {
    setDomainMsg(null);
    try {
      await api.verifyDomain(id);
      setTokenHint(null);
      setDomainMsg("Domen tasdiqlandi. Endi uni skanerlashingiz mumkin.");
      await loadDomains();
    } catch (e) {
      setDomainMsg(e instanceof Error ? e.message : "Tasdiqlash o'tmadi");
    }
  };

  const copyToken = async () => {
    if (!tokenHint) return;
    try {
      await navigator.clipboard.writeText(tokenHint.content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch { /* clipboard blocked: the text is still selectable */ }
  };

  const startScan = async (target: string, approved: boolean) => {
    setError(null);
    if (!target.trim()) { setError("Avval sayt manzilini kiriting, masalan https://app.example.com"); return; }
    if (!approved) { setError("Davom etishdan oldin tasdiqlang: bu sayt sizniki yoki sizda yozma ruxsat bor."); return; }
    setBusy(true);
    try {
      const started = await api.urlScanStart(target.trim(), true);
      setJob({
        id: started.id, url: started.url, status: "QUEUED", startedAt: new Date().toISOString(),
        progress: { sent: 0, budget: 0, probesInBank: 0, routes: 0 }, findings: [], notes: [],
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Skan boshlanmadi");
    } finally {
      setBusy(false);
    }
  };

  const start = () => startScan(url, confirmed);

  // An outside request (demo app, repo live URL) fills the form and starts the scan once.
  useEffect(() => {
    if (!request) return;
    setUrl(request.url);
    setConfirmed(true);
    void startScan(request.url, true);
    onRequestHandled?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request?.seq]);

  const downloadReport = async (id: string) => {
    const res = await fetch(`${api.base}/api/url-scan/${encodeURIComponent(id)}/report.md`, {
      headers: { authorization: `Bearer ${getToken() ?? ""}` },
    });
    if (!res.ok) { setError("Hisobot yuklanmadi"); return; }
    const blob = await res.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `debughunter-${id}.md`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const verifiedCount = domains.filter((d) => d.verified).length;
  const running = job?.status === "QUEUED" || job?.status === "RUNNING";
  const sorted = job ? [...job.findings].sort((a, b) => SEVERITIES.indexOf(a.severity as never) - SEVERITIES.indexOf(b.severity as never)) : [];
  const counts = SEVERITIES.map((s) => [s, sorted.filter((f) => f.severity === s).length] as const);
  const pct = job && job.progress.budget ? Math.min(100, Math.round((job.progress.sent / job.progress.budget) * 100)) : 0;

  return (
    <section className="mt-5 space-y-7 rounded-2xl border border-[#E2E8F0] bg-white p-5 sm:p-6">
      <header>
        <h2 className="text-lg font-bold text-[#0F172A]">Sayt xavfsizlik skaneri</h2>
        <p className="mt-1 text-sm text-[#64748B]">Avval saytingiz egaligini tasdiqlang, keyin uni skanerlang. Faqat tasdiqlangan zaifliklar chiqariladi.</p>
      </header>

      {/* Step 1: ownership */}
      <div className="space-y-3">
        <Step n={1} title="Domenni tasdiqlang" hint="Tokenni saytingizning /.well-known/debughunter-verify.txt fayliga joylang." />
        <div className="flex flex-col gap-2 pl-0 sm:flex-row sm:pl-10">
          <input
            value={newHost}
            onChange={(e) => setNewHost(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void addDomain(); }}
            placeholder="app.example.com"
            className={INPUT}
          />
          <button onClick={() => void addDomain()} className="rounded-xl border border-[#2563EB] bg-white px-4 py-3 text-sm font-semibold text-[#2563EB] hover:bg-[#EFF6FF]">
            Domen qo'shish
          </button>
        </div>

        {tokenHint && (
          <div className="ml-0 space-y-2 rounded-xl border border-[#BFDBFE] bg-[#EFF6FF] p-4 sm:ml-10">
            <p className="text-sm text-[#1E3A8A]">Quyidagi matnni shu manzilga joylang, keyin «Tasdiqlash» ni bosing:</p>
            <p className="break-all font-mono text-xs text-[#1E40AF]">{tokenHint.url}</p>
            <div className="flex items-start gap-2">
              <code className="flex-1 break-all rounded-lg bg-white px-3 py-2 font-mono text-xs text-[#0F172A] ring-1 ring-[#BFDBFE]">{tokenHint.content}</code>
              <button onClick={() => void copyToken()} className="shrink-0 rounded-lg bg-[#2563EB] px-3 py-2 text-xs font-semibold text-white hover:bg-[#1D4ED8]">
                {copied ? "Nusxalandi" : "Nusxalash"}
              </button>
            </div>
          </div>
        )}

        {domainMsg && <p className="break-all pl-0 text-sm text-[#475569] sm:pl-10">{domainMsg}</p>}

        {domains.length > 0 ? (
          <ul className="grid gap-2 sm:pl-10">
            {domains.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E2E8F0] px-3.5 py-2.5">
                <span className="font-mono text-sm text-[#0F172A]">{d.host}</span>
                {d.verified ? (
                  <span className="rounded-md bg-[#F0FDF4] px-2 py-0.5 text-xs font-semibold text-[#15803D]">Tasdiqlangan</span>
                ) : (
                  <button onClick={() => void verifyDomain(d.id)} className="text-xs font-semibold text-[#2563EB] hover:underline">Tasdiqlash</button>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-[#94A3B8] sm:pl-10">Hali domen qo'shilmagan.</p>
        )}
      </div>

      {/* Step 2: scan */}
      <div className="space-y-3">
        <Step n={2} title="Skanerlang" hint="Skaner admin sahifalar, standart parollar va 1000+ payload bilan server hujumlarini sinaydi." />
        {verifiedCount === 0 && (
          <p className="ml-0 rounded-lg bg-[#FFFBEB] px-3 py-2 text-sm text-[#92400E] sm:ml-10">Skanerlashdan oldin kamida bitta domenni tasdiqlang.</p>
        )}
        <div className="flex flex-col gap-2 sm:flex-row sm:pl-10">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void start(); }}
            placeholder="https://sizning-saytingiz.uz"
            className={INPUT}
          />
          <button
            onClick={() => void start()}
            disabled={busy || running}
            className="rounded-xl bg-[#2563EB] px-5 py-3 text-sm font-semibold text-white hover:bg-[#1D4ED8] disabled:opacity-40"
          >
            {running ? "Skanerlanmoqda…" : "Skanerlash"}
          </button>
        </div>
        <label className="flex items-start gap-2 text-xs text-[#475569] sm:pl-10">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} className="mt-0.5" />
          <span>Bu sayt menga tegishli yoki menda yozma ruxsat bor. Skaner saytga real so'rovlar yuboradi.</span>
        </label>
        {error && <p className="text-sm text-[#B91C1C] sm:pl-10">{error}</p>}
      </div>

      {/* Result */}
      {job && (
        <div className="space-y-4 border-t border-[#E2E8F0] pt-6">
          <div className="text-sm text-[#475569]">
            Sayt: <span className="font-mono text-[#0F172A]">{job.url}</span>
          </div>

          {job.status === "QUEUED" && <p className="text-sm text-[#475569]">Navbatda turibdi. Serverda boshqa skanlar ishlayotgan bo'lishi mumkin.</p>}

          {job.status === "RUNNING" && (
            <div>
              <div className="h-2 overflow-hidden rounded-full bg-[#E2E8F0]">
                <div className="h-2 bg-[#2563EB] transition-all" style={{ width: `${pct}%` }} />
              </div>
              <p className="mt-2 text-xs text-[#64748B]">
                {job.progress.sent} / {job.progress.budget || "…"} so'rov · {job.progress.routes} marshrut · {job.progress.probesInBank || "…"} payload
              </p>
            </div>
          )}

          {job.status === "FAILED" && <p className="text-sm text-[#B91C1C]">Skan to'xtadi: {job.error}</p>}

          {job.status === "DONE" && (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {counts.map(([s, n]) => (
                  <div key={s} className="rounded-xl border border-[#E2E8F0] p-3">
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 rounded-full ${SEV_DOT[s]}`} />
                      <span className="text-[11px] font-bold tracking-wide text-[#64748B]">{s}</span>
                    </div>
                    <div className="mt-1 text-2xl font-extrabold text-[#0F172A]">{n}</div>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-sm font-semibold text-[#0F172A]">
                  {sorted.length === 0 ? "Tasdiqlangan zaiflik topilmadi." : `${sorted.length} ta tasdiqlangan zaiflik topildi.`}
                </p>
                <button onClick={() => void downloadReport(job.id)} className="rounded-lg border border-[#E2E8F0] px-3 py-1.5 text-xs font-semibold text-[#2563EB] hover:bg-[#F8FAFC]">
                  Hisobotni yuklab olish (.md)
                </button>
              </div>

              <div className="grid gap-3">
                {sorted.map((f, i) => <FindingCard key={`${f.category}-${f.endpoint}-${f.param}-${i}`} f={f} />)}
              </div>

              {job.notes.length > 0 && (
                <details className="text-xs text-[#64748B]">
                  <summary className="cursor-pointer select-none font-semibold">Skan eslatmalari ({job.notes.length})</summary>
                  <ul className="mt-2 list-disc space-y-1 pl-5">
                    {job.notes.map((n, i) => <li key={i}>{n}</li>)}
                  </ul>
                </details>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}
