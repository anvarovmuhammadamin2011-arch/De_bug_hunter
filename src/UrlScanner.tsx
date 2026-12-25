import { useEffect, useRef, useState } from "react";
import { api, getToken, type DomainView, type UrlFinding, type UrlScanJob } from "./api";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

const SEV_CLASS: Record<string, string> = {
  CRITICAL: "bg-[#FEF2F2] text-[#B91C1C] border-[#FECACA]",
  HIGH: "bg-[#FFF7ED] text-[#C2410C] border-[#FED7AA]",
  MEDIUM: "bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]",
  LOW: "bg-[#F0FDF4] text-[#15803D] border-[#BBF7D0]",
};

function FindingCard({ f }: { f: UrlFinding }) {
  return (
    <div className="border border-[#E2E8F0] rounded-xl p-4 bg-white">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`text-[11px] font-bold px-2 py-0.5 rounded-md border ${SEV_CLASS[f.severity] ?? ""}`}>{f.severity}</span>
        <span className="text-sm font-semibold text-[#0F172A]">{f.title.split(" — ")[0]}</span>
        <span className="text-xs text-[#94A3B8] font-mono">{f.cwe}</span>
      </div>
      <div className="mt-2 text-xs font-mono text-[#475569] break-all">
        {f.method} {f.endpoint} · parametr: <span className="text-[#0F172A]">{f.param}</span>
      </div>
      <div className="mt-2 text-xs text-[#475569]">
        <span className="font-semibold">Payload:</span>
        <code className="block mt-1 font-mono text-[11px] bg-[#F8FAFC] border border-[#E2E8F0] rounded-md px-2 py-1.5 break-all">{f.payload}</code>
      </div>
      <p className="mt-2 text-xs text-[#475569]"><span className="font-semibold">Dalil:</span> {f.evidence}</p>
      <p className="mt-2 text-xs text-[#15803D]"><span className="font-semibold">Tuzatish:</span> {f.fix}</p>
    </div>
  );
}

export function UrlScanner() {
  const [url, setUrl] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [job, setJob] = useState<UrlScanJob | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [domains, setDomains] = useState<DomainView[]>([]);
  const [newHost, setNewHost] = useState("");
  const [domainMsg, setDomainMsg] = useState<string | null>(null);
  const timer = useRef<number | null>(null);

  const loadDomains = async () => {
    try { setDomains((await api.domains()).domains); } catch { /* not signed in: the panel stays empty */ }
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
    if (!newHost.trim()) { setDomainMsg("Avval domen kiriting, masalan app.example.com"); return; }
    try {
      const d = await api.addDomain(newHost.trim());
      setNewHost("");
      setDomainMsg(`Tokenni ${d.verifyUrl} manziliga joylashtiring, matni aynan shu bo'lsin: ${d.fileContent}`);
      await loadDomains();
    } catch (e) {
      setDomainMsg(e instanceof Error ? e.message : "Domen qo'shilmadi");
    }
  };

  const verifyDomain = async (id: string) => {
    setDomainMsg(null);
    try {
      await api.verifyDomain(id);
      setDomainMsg("Domen tasdiqlandi. Endi uni skanerlashingiz mumkin.");
      await loadDomains();
    } catch (e) {
      setDomainMsg(e instanceof Error ? e.message : "Tasdiqlash o'tmadi");
    }
  };

  const start = async () => {
    setError(null);
    if (!url.trim()) { setError("Avval sayt manzilini kiriting, masalan https://app.example.com"); return; }
    if (!confirmed) { setError("Davom etishdan oldin tasdiqlang: bu sayt sizniki yoki sizda yozma ruxsat bor."); return; }
    setBusy(true);
    try {
      const started = await api.urlScanStart(url.trim(), true);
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

  const running = job?.status === "QUEUED" || job?.status === "RUNNING";
  const sorted = job ? [...job.findings].sort((a, b) => SEVERITIES.indexOf(a.severity as never) - SEVERITIES.indexOf(b.severity as never)) : [];
  const counts = SEVERITIES.map((s) => [s, sorted.filter((f) => f.severity === s).length] as const);
  const pct = job && job.progress.budget ? Math.min(100, Math.round((job.progress.sent / job.progress.budget) * 100)) : 0;

  return (
    <section className="mt-5 bg-white border border-[#E2E8F0] rounded-2xl p-5 sm:p-6">
      <h2 className="text-lg font-bold text-[#0F172A]">Domenlarim</h2>
      <p className="mt-1 text-sm text-[#475569]">
        Faqat o'zingiz egasi bo'lgan saytlarni skanerlash mumkin. Domenni qo'shing, tokenni sayt ildizidagi <span className="font-mono">/.well-known/debughunter-verify.txt</span> fayliga joylang va tasdiqlang.
      </p>
      <div className="mt-4 flex flex-col sm:flex-row gap-2">
        <input
          value={newHost}
          onChange={(e) => setNewHost(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") void addDomain(); }}
          placeholder="app.example.com"
          className="flex-1 font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15"
        />
        <button onClick={() => void addDomain()} className="bg-white border border-[#2563EB] text-[#2563EB] hover:bg-[#EFF6FF] text-sm font-semibold px-4 py-3 rounded-xl">Domen qo'shish</button>
      </div>
      {domainMsg && <p className="mt-3 text-sm text-[#475569] break-all">{domainMsg}</p>}
      {domains.length > 0 && (
        <ul className="mt-3 grid gap-2">
          {domains.map((d) => (
            <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 border border-[#E2E8F0] rounded-xl px-3.5 py-2.5">
              <span className="font-mono text-sm text-[#0F172A]">{d.host}</span>
              {d.verified ? (
                <span className="text-xs font-semibold text-[#15803D]">Tasdiqlangan</span>
              ) : (
                <button onClick={() => void verifyDomain(d.id)} className="text-xs font-semibold text-[#2563EB] hover:underline">Tekshirish</button>
              )}
            </li>
          ))}
        </ul>
      )}

      <h2 className="mt-8 text-lg font-bold text-[#0F172A]">Sayt URL'ini tekshirish</h2>
      <p className="mt-1 text-sm text-[#475569]">
        Skaner uch bosqichda ishlaydi: admin sahifalar, standart parollar (har bir hisob uchun eng ko'pi 3 urinish), keyin server hujumlari (1000+ payload). Faqat tasdiqlangan domenlar tekshiriladi va faqat tasdiqlangan zaifliklar chiqadi.
      </p>

      <div className="mt-4 flex flex-col sm:flex-row gap-2">
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") void start(); }}
          placeholder="https://sizning-saytingiz.uz"
          className="flex-1 font-mono text-sm bg-[#F8FAFC] border border-[#E2E8F0] rounded-xl px-3.5 py-3 outline-none focus:border-[#2563EB] focus:bg-white focus:ring-2 focus:ring-[#2563EB]/15"
        />
        <button
          onClick={() => void start()}
          disabled={busy || running}
          className="bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-40 text-white text-sm font-semibold px-5 py-3 rounded-xl"
        >
          {running ? "Tekshirilmoqda…" : "Tekshirish"}
        </button>
      </div>

      <label className="mt-3 flex items-start gap-2 text-xs text-[#475569]">
        <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} className="mt-0.5" />
        <span>Bu sayt menga tegishli yoki menda uni tekshirishga yozma ruxsat bor. Hujumlar sayt serveriga real so'rovlar yuboradi.</span>
      </label>

      {error && <p className="mt-3 text-sm text-[#B91C1C]">{error}</p>}

      {job && (
        <div className="mt-5">
          <div className="text-sm text-[#475569]">
            Sayt: <span className="font-mono text-[#0F172A]">{job.url}</span>
          </div>

          {job.status === "QUEUED" && <p className="mt-3 text-sm text-[#475569]">Navbatda turibdi. Serverda boshqa skanlar ishlayotgan bo'lishi mumkin.</p>}

          {job.status === "RUNNING" && (
            <div className="mt-3">
              <div className="h-2 bg-[#E2E8F0] rounded-full overflow-hidden">
                <div className="h-2 bg-[#2563EB] transition-all" style={{ width: `${pct}%` }} />
              </div>
              <p className="mt-1.5 text-xs text-[#94A3B8]">
                {job.progress.sent} / {job.progress.budget || "…"} so'rov · {job.progress.routes} marshrut · {job.progress.probesInBank || "…"} payload variant
              </p>
            </div>
          )}

          {job.status === "FAILED" && <p className="mt-3 text-sm text-[#B91C1C]">Skan to'xtadi: {job.error}</p>}

          {job.status === "DONE" && (
            <>
              <div className="mt-4 flex flex-wrap gap-2">
                {counts.map(([s, n]) => (
                  <span key={s} className={`text-xs font-bold px-2.5 py-1 rounded-lg border ${SEV_CLASS[s]}`}>{s}: {n}</span>
                ))}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <p className="text-sm font-semibold text-[#0F172A]">
                  {sorted.length === 0 ? "Tasdiqlangan zaiflik topilmadi." : `${sorted.length} ta tasdiqlangan zaiflik topildi.`}
                </p>
                <button onClick={() => void downloadReport(job.id)} className="text-xs font-semibold text-[#2563EB] hover:underline">Hisobotni yuklab olish (.md)</button>
              </div>
              <div className="mt-3 grid gap-3">
                {sorted.map((f, i) => <FindingCard key={`${f.category}-${f.endpoint}-${f.param}-${i}`} f={f} />)}
              </div>
              {job.notes.length > 0 && (
                <ul className="mt-4 text-xs text-[#94A3B8] list-disc pl-5 space-y-1">
                  {job.notes.map((n, i) => <li key={i}>{n}</li>)}
                </ul>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}
