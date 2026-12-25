import { runUrlScan, type UrlScanJob } from "./url-scanner.js";
import { saveUrlScanResult } from "./db.js";

/**
 * Shared scan queue for all users. Limits:
 * - at most MAX_RUNNING scans at once on this server,
 * - at most one running scan per host (two scans on one site would double the load),
 * - at most MAX_QUEUED waiting scans (memory bound).
 * Live progress lives in memory while a scan runs; the final result is written to the database.
 */
const MAX_RUNNING = 2;
const MAX_QUEUED = 50;
const BUDGET = 8000;
const DEADLINE_MS = 10 * 60_000;

interface Entry { id: string; host: string; job: UrlScanJob }

const waiting: Entry[] = [];
const running = new Map<string, Entry>();
const busyHosts = new Set<string>();

export function queueFull(): boolean {
  return waiting.length >= MAX_QUEUED;
}

/** Live job for a scan that is queued or running in this process, or null. */
export function liveJob(id: string): UrlScanJob | null {
  return running.get(id)?.job ?? waiting.find((e) => e.id === id)?.job ?? null;
}

export function enqueueScan(id: string, host: string, job: UrlScanJob): void {
  waiting.push({ id, host, job });
  pump();
}

function pump(): void {
  while (running.size < MAX_RUNNING) {
    const idx = waiting.findIndex((e) => !busyHosts.has(e.host));
    if (idx < 0) return;
    const [entry] = waiting.splice(idx, 1);
    start(entry);
  }
}

function start(entry: Entry): void {
  entry.job.status = "RUNNING";
  running.set(entry.id, entry);
  busyHosts.add(entry.host);
  runUrlScan(entry.job, { budget: BUDGET, deadlineMs: DEADLINE_MS, concurrency: 8 }).then(
    () => finish(entry, "DONE", null),
    (err: unknown) => finish(entry, "FAILED", err instanceof Error ? err.message : String(err)),
  );
}

async function finish(entry: Entry, status: "DONE" | "FAILED", error: string | null): Promise<void> {
  const finishedAt = new Date().toISOString();
  entry.job.status = status;
  entry.job.finishedAt = finishedAt;
  entry.job.error = error ?? undefined;
  running.delete(entry.id);
  busyHosts.delete(entry.host);
  try {
    await saveUrlScanResult(entry.id, status, {
      progress: entry.job.progress as unknown as Record<string, unknown>,
      findings: entry.job.findings,
      notes: entry.job.notes,
      error,
      finishedAt,
    });
  } catch (err) {
    console.error(`[url-scan] could not save result for ${entry.id}:`, err);
  }
  console.log(`[url-scan] ${entry.id} ${status} (${entry.job.findings.length} finding(s))`);
  pump();
}
