import { useState, type ReactNode } from "react";
import { Check, Copy, Radar, ShieldCheck } from "lucide-react";
import { t } from "./i18n";

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch { /* noop */ }
    ta.remove();
    return true;
  }
}

export function Logo({ onClick, light = false }: { onClick?: () => void; light?: boolean }) {
  return (
    <button onClick={onClick} className="flex items-center gap-2.5 shrink-0" aria-label="DebugHunter home">
      <span className="relative grid place-items-center w-9 h-9 rounded-[10px] bg-[#2563EB] text-white">
        <Radar size={19} strokeWidth={2.2} />
        <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-emerald-400 border-2 border-white pulse-dot" />
      </span>
      <span className={`text-[17px] font-bold tracking-tight ${light ? "text-white" : "text-[#0F172A]"}`}>
        Debug<span className="text-[#2563EB]">Hunter</span>
        <span className={`hidden min-[430px]:inline-flex ml-1.5 align-middle text-[10px] font-semibold px-1.5 py-0.5 rounded-md border ${light ? "border-white/25 text-white/80" : "border-[#E2E8F0] text-[#475569] bg-[#F8FAFC]"}`}>AI</span>
      </span>
    </button>
  );
}

export function CopyBtn({ text, label = "Copy", dark = false, toast }: { text: string; label?: string; dark?: boolean; toast?: (m: string) => void }) {
  const [done, setDone] = useState(false);
  const doCopy = async () => {
    await copyText(text);
    setDone(true);
    toast?.(t('copy_copied'));
    setTimeout(() => setDone(false), 1800);
  };
  return (
    <button
      onClick={doCopy}
      className={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1.5 rounded-lg border transition-colors ${
        dark
          ? "border-white/15 bg-white/5 text-slate-200 hover:bg-white/10"
          : "border-[#E2E8F0] bg-white text-[#475569] hover:text-[#0F172A] hover:border-slate-300"
      }`}
    >
      {done ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
      {done ? "Copied" : label}
    </button>
  );
}

export function CodeBlock({ code, title, right, tone = "dark", className = "" }: { code: string; title?: string; right?: ReactNode; tone?: "dark" | "light"; className?: string }) {
  const dark = tone === "dark";
  return (
    <div className={`min-w-0 max-w-full rounded-xl overflow-hidden border ${dark ? "border-[#1E293B] bg-[#0B1220]" : "border-[#E2E8F0] bg-[#F8FAFC]"} ${className}`}>
      {(title || right) && (
        <div className={`flex items-center justify-between px-4 py-2.5 border-b ${dark ? "border-white/10" : "border-[#E2E8F0]"}`}>
          <span className={`font-mono text-[11px] tracking-wide ${dark ? "text-slate-400" : "text-[#475569]"}`}>{title}</span>
          {right}
        </div>
      )}
      <div className="overflow-x-auto thin-scroll">
        <pre className={`px-4 py-3.5 font-mono text-[12.5px] leading-[1.7] min-w-max ${dark ? "text-slate-200" : "text-[#334155]"}`}>
          {code.split("\n").map((line, i) => (
            <div key={i} className="flex gap-4">
              <span className={`w-5 text-right select-none shrink-0 ${dark ? "text-slate-600" : "text-slate-300"}`}>{i + 1}</span>
              <span className="whitespace-pre">{line || " "}</span>
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}

/** Light diff-friendly code block for vulnerable vs patched */
export function DiffBlock({ code, variant }: { code: string; variant: "vuln" | "patch" }) {
  return (
    <div className={`rounded-xl border overflow-hidden ${variant === "vuln" ? "border-red-200 bg-red-50/40" : "border-emerald-200 bg-emerald-50/40"}`}>
      <div className="overflow-x-auto thin-scroll">
        <pre className="px-4 py-3.5 font-mono text-[12.5px] leading-[1.7] min-w-max text-[#334155]">
          {code.split("\n").map((line, i) => (
            <div key={i} className="flex gap-3">
              <span className={`w-4 text-right select-none shrink-0 font-bold ${variant === "vuln" ? "text-red-400" : "text-emerald-500"}`}>{variant === "vuln" ? "−" : "+"}</span>
              <span className="whitespace-pre">{line || " "}</span>
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}

export function ScoreGauge({ score, size = 112 }: { score: number; size?: number }) {
  const r = 46;
  const c = 2 * Math.PI * r;
  const color = score >= 80 ? "#10B981" : score >= 60 ? "#F59E0B" : "#EF4444";
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#E2E8F0" strokeWidth="9" fill="none" />
        <circle
          cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth="9" fill="none" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c - (score / 100) * c}
          style={{ transition: "stroke-dashoffset 1s ease" }}
        />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className="text-[26px] leading-none font-extrabold text-[#0F172A]">{score}</div>
          <div className="text-[10px] font-semibold tracking-widest text-[#475569] mt-0.5">/ 100</div>
        </div>
      </div>
    </div>
  );
}

export function StatusPill({ children, tone = "blue" }: { children: ReactNode; tone?: "blue" | "green" | "red" | "slate" | "amber" }) {
  const tones: Record<string, string> = {
    blue: "bg-[#EFF6FF] text-[#2563EB] border-[#BFDBFE]",
    green: "bg-emerald-50 text-emerald-600 border-emerald-200",
    red: "bg-red-50 text-red-600 border-red-200",
    slate: "bg-[#F8FAFC] text-[#475569] border-[#E2E8F0]",
    amber: "bg-amber-50 text-amber-700 border-amber-200",
  };
  return <span className={`inline-flex items-center gap-1.5 text-[11px] font-bold tracking-wide px-2.5 py-1 rounded-full border ${tones[tone]}`}>{children}</span>;
}

export function Toast({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return (
    <div className="fixed bottom-6 left-1/2 -translate-x-1/2 z-[80] fade-up no-print">
      <div className="flex items-center gap-2.5 bg-[#0F172A] text-white text-sm font-medium pl-3 pr-4 py-3 rounded-xl shadow-xl shadow-slate-900/20 border border-white/10">
        <span className="grid place-items-center w-6 h-6 rounded-full bg-emerald-500/20 text-emerald-400"><ShieldCheck size={14} /></span>
        {msg}
      </div>
    </div>
  );
}

export function SectionHeading({ eyebrow, title, sub }: { eyebrow: string; title: string; sub?: string }) {
  return (
    <div className="text-center max-w-2xl mx-auto">
      <div className="inline-flex items-center gap-1.5 text-[11px] font-bold tracking-[0.14em] uppercase text-[#2563EB] bg-[#EFF6FF] border border-[#BFDBFE] px-3 py-1 rounded-full">{eyebrow}</div>
      <h2 className="mt-4 text-3xl sm:text-4xl font-extrabold tracking-tight text-[#0F172A]">{title}</h2>
      {sub && <p className="mt-3 text-[16px] leading-relaxed text-[#475569]">{sub}</p>}
    </div>
  );
}
