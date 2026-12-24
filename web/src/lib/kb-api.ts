import { http } from "@/lib/api";
import type {
  FindingDistillBatchResult,
  FindingDistillDraft,
  FindingDistillPreview,
  FindingDistillResult,
  KBEntry,
  KBEntryDetail,
  KBReportParseResp,
  KBSource,
  KBStats,
  KBSyncRun,
} from "@/lib/types";

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

export const kbApi = {
  kbStats: () => get<KBStats>("/kb/stats"),
  kbEntries: (params?: {
    q?: string;
    products?: string;
    min_severity?: string;
    kind?: string;
    actively_exploited?: boolean;
    has_poc?: boolean;
    matched_assets_only?: boolean;
    source?: string;
    limit?: number;
    offset?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set("q", params.q);
    if (params?.products) sp.set("products", params.products);
    if (params?.min_severity && params.min_severity !== "all") sp.set("min_severity", params.min_severity);
    if (params?.kind && params.kind !== "all") sp.set("kind", params.kind);
    if (params?.actively_exploited) sp.set("actively_exploited", "1");
    if (params?.has_poc) sp.set("has_poc", "1");
    if (params?.matched_assets_only) sp.set("matched_assets_only", "1");
    if (params?.source) sp.set("source", params.source);
    sp.set("limit", String(params?.limit ?? 20));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ items: KBEntry[] | null; total: number }>(`/kb/entries?${sp}`);
  },
  kbEntry: (id: number) => get<KBEntryDetail>(`/kb/entries/${id}`),
  kbCreateEntry: (body: Partial<KBEntry>) => post<KBEntry>("/kb/entries", body),
  kbUpdateEntry: (id: number, body: Partial<KBEntry>) => put<KBEntry>(`/kb/entries/${id}`, body),
  kbDeleteEntry: (id: number) => del<{ ok: boolean }>(`/kb/entries/${id}`),
  kbDistillEntry: (id: number) => post<KBEntry>(`/kb/entries/${id}/distill`),
  kbCreateVerifyTask: (id: number, assetIds: number[]) =>
    post<{ task_id: string; paused: boolean; message: string }>(`/kb/entries/${id}/create-verify-task`, {
      asset_ids: assetIds,
    }),
  kbImport: (body: { format?: string; content?: string; entries?: Partial<KBEntry>[] }) =>
    post<{ imported: number; ids: number[] | null }>("/kb/import", body),
  parseKBReportFiles: (files: File[], useLLM: boolean) => {
    const body = new FormData();
    for (const file of files) body.append("files", file);
    body.append("use_llm", useLLM ? "true" : "false");
    return http<KBReportParseResp>("/kb/import/parse-file", { method: "POST", body });
  },
  kbSources: () => get<{ sources: KBSource[] | null }>("/kb/sources"),
  kbCreateSource: (body: {
    key: string;
    name: string;
    kind: string;
    enabled?: boolean;
    sync_interval_sec?: number;
    config?: Record<string, unknown>;
  }) => post<KBSource>("/kb/sources", body),
  kbUpdateSource: (id: number, body: Partial<KBSource> & { config?: Record<string, unknown> }) =>
    put<KBSource>(`/kb/sources/${id}`, body),
  kbDeleteSource: (id: number) => del<{ ok: boolean }>(`/kb/sources/${id}`),
  kbSyncSource: (id: number) => post<{ status: string }>(`/kb/sources/${id}/sync`),
  kbPurgeHollow: () => post<{ purged_count: number }>("/kb/purge-hollow"),
  kbSyncRuns: (sourceId?: number) =>
    get<{ runs: KBSyncRun[] | null }>(`/kb/sync-runs${sourceId ? `?source_id=${sourceId}` : ""}`),
  distillFindingPreview: (id: string, body?: { extra_notes?: string; target_kb_id?: number }) =>
    post<FindingDistillPreview>(`/findings/${id}/distill-preview`, body ?? {}),
  distillFindingKB: (
    id: string,
    body?: { mode: string; target_kb_id?: number; draft: FindingDistillDraft; extra_notes?: string },
  ) => post<FindingDistillResult>(`/findings/${id}/distill-kb`, body),
  batchDistillFindings: (findingIds: number[]) =>
    post<FindingDistillBatchResult>("/findings/batch-distill-kb", { finding_ids: findingIds, mode: "auto" }),
};
