"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { BoxesIcon, BugIcon, CrosshairIcon, LibraryIcon, ListChecksIcon, SearchIcon, ShieldAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { StatusBadge } from "@/components/status-badge";
import { useUITranslation, type UITranslate } from "@/i18n/use-ui-translation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { TablePagination } from "@/components/table-pagination";
import { kbApi as api } from "@/lib/kb-api";
import { cn } from "@/lib/utils";
import type { KBEntry, KBEntryDetail, KBReportParseResp, KBSource, KBStats, KBSyncRun } from "@/lib/types";

const CLUE_KEY = "screen.fe1d0953493b57";

// 存 key 而非译文：模块级缓存会让语言切换后标签停留在旧语言。
const KIND_LABEL_KEY: Record<string, string> = {
  cve: "screen.b0475a364bcbc5",
  methodology: "screen.22b9f0b6621280",
  checklist: "screen.188bc79127e866",
};

const SOURCE_KIND: Record<string, string> = {
  cisa_kev: "KEV",
  kev: "KEV",
  nuclei: "Nuclei",
  nvd: "NVD",
  ghsa: "GHSA",
  avd: "AVD",
  seebug: "Seebug",
  rss: "RSS",
  git_markdown: "Git Markdown",
};

const SOURCE_KEY: Record<string, string> = {
  cisa_kev: "KEV",
  nuclei_templates: "Nuclei",
  nvd_cve: "NVD",
  github_ghsa: "GHSA",
  aliyun_avd: "AVD",
  seebug_rss: "Seebug",
  custom_git_kb: "Git",
};

function kindLabel(kind: string, ui: UITranslate) {
  const k = KIND_LABEL_KEY[kind];
  return k ? ui(k) : kind === "poc" ? "PoC" : kind;
}

function sourceLabel(key: string) {
  return SOURCE_KEY[key] || SOURCE_KIND[key] || key;
}

function syncStatusLabel(status: string, ui: UITranslate) {
  if (!status) return ui("screen.9a964fbc3d5a15");
  if (status === "ok" || status === "success") return ui("screen.053461ce86d265");
  if (status === "error" || status === "failed") return ui("screen.28384d7afd2e4f");
  if (status === "running" || status === "started") return ui("screen.dc9591e56d502b");
  return status;
}

function SyncStatusBadge({ status }: { status: string }) {
  const { ui } = useUITranslation();
  const failed = status === "error" || status === "failed";
  return <Badge variant={failed ? "destructive" : status ? "secondary" : "outline"}>{syncStatusLabel(status, ui)}</Badge>;
}

function SeverityMark({ value }: { value: string }) {
  const { ui } = useUITranslation();
  if (!value || value === "info") return <Badge variant="outline">{ui("screen.f56c6c82203b33")}</Badge>;
  return <StatusBadge domain="severity" value={value} dot />;
}

type Filters = {
  q: string;
  kind: string;
  min_severity: string;
  actively_exploited: boolean;
  has_poc: boolean;
  matched_assets_only: boolean;
  source: string;
};

const emptyFilters: Filters = {
  q: "",
  kind: "all",
  min_severity: "all",
  actively_exploited: false,
  has_poc: false,
  matched_assets_only: false,
  source: "",
};

export default function KnowledgePage() {
  return (
    <React.Suspense fallback={null}>
      <KnowledgeInner />
    </React.Suspense>
  );
}

function KnowledgeInner() {
  const { ui } = useUITranslation();
  const search = useSearchParams();
  const [stats, setStats] = React.useState<KBStats | null>(null);
  const [filters, setFilters] = React.useState<Filters>(emptyFilters);
  const [q, setQ] = React.useState("");
  const [items, setItems] = React.useState<KBEntry[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [loading, setLoading] = React.useState(true);
  const [detailId, setDetailId] = React.useState<number | null>(null);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [importOpen, setImportOpen] = React.useState(false);

  const loadStats = React.useCallback(() => {
    api.kbStats().then(setStats).catch((e) => toast.error((e as Error).message));
  }, []);

  const loadList = React.useCallback((next: Filters, pageNum: number, size: number) => {
    setLoading(true);
    api
      .kbEntries({ ...next, limit: size, offset: (pageNum - 1) * size })
      .then((result) => {
        setItems(result.items ?? []);
        setTotal(result.total);
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    loadStats();
    loadList(emptyFilters, 1, 20);
  }, [loadList, loadStats]);

  React.useEffect(() => {
    const raw = search.get("entry");
    if (raw && Number(raw) > 0) setDetailId(Number(raw));
  }, [search]);

  const apply = (patch: Partial<Filters>) => {
    const next = { ...filters, ...patch };
    setFilters(next);
    if (patch.q !== undefined) setQ(patch.q);
    setPage(1);
    loadList(next, 1, pageSize);
  };

  const changePage = (nextPage: number) => {
    setPage(nextPage);
    loadList(filters, nextPage, pageSize);
  };

  const changePageSize = (size: number) => {
    setPageSize(size);
    setPage(1);
    loadList(filters, 1, size);
  };

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-semibold text-xl tracking-tight">{ui("screen.975b35f9c2b114")}</h1>
          <p className="text-muted-foreground text-sm">{ui(CLUE_KEY)}</p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => setImportOpen(true)}>
            {ui("screen.576d81bb0631b1")}
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            {ui("screen.ef8082ef4a53e4")}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
        <StatCard icon={<LibraryIcon className="size-5" aria-hidden />} label={ui("screen.fee60ae594c110")} value={stats?.total} onClick={() => apply(emptyFilters)} />
        <StatCard
          icon={<ShieldAlertIcon className="size-5" aria-hidden />}
          label={ui("screen.350a4c722f5139")}
          value={stats?.kev}
          tone="text-rose-600"
          onClick={() => apply({ ...emptyFilters, actively_exploited: true })}
        />
        <StatCard
          icon={<ListChecksIcon className="size-5" aria-hidden />}
          label={ui("screen.d9a49eba38a3a9")}
          value={stats?.methodology}
          onClick={() => apply({ ...emptyFilters, kind: "methodology" })}
        />
        <StatCard
          icon={<BugIcon className="size-5" aria-hidden />}
          label={ui("screen.7eab7c80125b34")}
          value={stats?.with_poc}
          tone="text-amber-500"
          onClick={() => apply({ ...emptyFilters, has_poc: true })}
        />
        <StatCard
          icon={<CrosshairIcon className="size-5" aria-hidden />}
          label={ui("screen.7fe0322001452d")}
          value={stats?.matched_entries}
          onClick={() => apply({ ...emptyFilters, matched_assets_only: true })}
        />
        <StatCard icon={<BoxesIcon className="size-5" aria-hidden />} label={ui("screen.5fafe7f25006e6")} value={stats?.matched_assets} />
      </div>

      <Tabs defaultValue="search" className="min-w-0 gap-4">
        <TabsList>
          <TabsTrigger value="search">{ui("screen.f0f488024f8226")}</TabsTrigger>
          <TabsTrigger value="sources">{ui("screen.d799b80f073bbf")}</TabsTrigger>
        </TabsList>
        <TabsContent value="search" className="min-w-0 space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <InputGroup className="w-full sm:w-72">
              <InputGroupInput
                type="search"
                value={q}
                placeholder={ui("screen.81545d140e71f3")}
                aria-label={ui("screen.0350ac1ca926f4")}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") apply({ q });
                }}
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden />
              </InputGroupAddon>
            </InputGroup>
            <Select value={filters.kind} onValueChange={(value) => apply({ kind: value })}>
              <SelectTrigger className="w-36">
                <SelectValue placeholder={ui("screen.ba40014ff496f6")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{ui("screen.267c4a7a86dd18")}</SelectItem>
                  <SelectItem value="cve">{ui("screen.b0475a364bcbc5")}</SelectItem>
                  <SelectItem value="poc">PoC</SelectItem>
                  <SelectItem value="methodology">{ui("screen.22b9f0b6621280")}</SelectItem>
                  <SelectItem value="checklist">{ui("screen.188bc79127e866")}</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
            <Select value={filters.min_severity} onValueChange={(value) => apply({ min_severity: value })}>
              <SelectTrigger className="w-36">
                <SelectValue placeholder={ui("screen.33771717380700")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{ui("screen.cf183bb765df74")}</SelectItem>
                  <SelectItem value="critical">{ui("screen.b5cdc3c9e57a52")}</SelectItem>
                  <SelectItem value="high">{ui("screen.e5f545e88c06f8")}</SelectItem>
                  <SelectItem value="medium">{ui("screen.d79e5e7776b21e")}</SelectItem>
                  <SelectItem value="low">{ui("screen.ad89843cf68b9a")}</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
            <Button size="sm" variant="outline" onClick={() => apply({ q })}>
              {ui("screen.44ce7ae909bbb2")}
            </Button>
            <label className="flex items-center gap-2 text-muted-foreground text-sm">
              <Switch checked={filters.matched_assets_only} onCheckedChange={(v) => apply({ matched_assets_only: v })} />
              {ui("screen.e11117023602a0")}
            </label>
            <label className="flex items-center gap-2 text-muted-foreground text-sm">
              <Switch checked={filters.actively_exploited} onCheckedChange={(v) => apply({ actively_exploited: v })} />
              {ui("screen.124bc23753e5c8")}
            </label>
            <label className="flex items-center gap-2 text-muted-foreground text-sm">
              <Switch checked={filters.has_poc} onCheckedChange={(v) => apply({ has_poc: v })} />
              {ui("screen.d0dd0bae1c0cc8")}
            </label>
            <label className="flex items-center gap-2 text-muted-foreground text-sm">
              <Switch
                checked={filters.source === "finding_distilled"}
                onCheckedChange={(v) => apply({ source: v ? "finding_distilled" : "" })}
              />
              {ui("screen.92951efe406d46")}
            </label>
          </div>
          <Card className="min-w-0 gap-0 overflow-hidden py-0">
            <CardContent className="px-0">
              <Table className="table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[34%]">{ui("screen.c3405f8c7d9d39")}</TableHead>
                    <TableHead className="w-[14%]">{ui("screen.fc14772145c2f2")}</TableHead>
                    <TableHead className="w-[8%]">{ui("screen.ba40014ff496f6")}</TableHead>
                    <TableHead className="w-[10%]">{ui("screen.33771717380700")}</TableHead>
                    <TableHead className="w-[8%]">CVSS</TableHead>
                    <TableHead className="w-[12%]">{ui("screen.a488e93d69cc12")}</TableHead>
                    <TableHead>{ui("screen.aea82737cc0186")}</TableHead>
                    <TableHead className="w-[8%]">{ui("screen.393df9bb13ea49")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item) => {
                    const products = (item.products ?? []).filter(Boolean);
                    const sources = item.source_keys ?? [];
                    return (
                      <TableRow key={item.id} className="cursor-pointer" onClick={() => setDetailId(item.id)}>
                        <TableCell className="overflow-hidden">
                          <div className="truncate font-medium" title={item.title}>
                            {item.title}
                          </div>
                          <div className="truncate text-muted-foreground text-xs" title={item.summary}>
                            {item.summary}
                          </div>
                        </TableCell>
                        <TableCell className="overflow-hidden">
                          <code className="block truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground" title={item.external_id || item.nkey}>
                            {item.external_id || "—"}
                          </code>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{kindLabel(item.kind, ui)}</Badge>
                        </TableCell>
                        <TableCell>
                          <SeverityMark value={item.severity} />
                        </TableCell>
                        <TableCell className="text-xs tabular-nums">{item.cvss_score ?? "—"}</TableCell>
                        <TableCell className="overflow-hidden text-xs">
                          <span className="block truncate" title={sources.join(" · ")}>
                            {sources.map(sourceLabel).join(" · ") || "—"}
                          </span>
                        </TableCell>
                        <TableCell className="overflow-hidden text-xs">
                          <span className="block truncate" title={products.join("、")}>
                            {products.slice(0, 2).join("、") || "—"}
                            {products.length > 2 ? ` +${products.length - 2}` : ""}
                          </span>
                        </TableCell>
                        <TableCell>
                          {item.matched_asset_count ? (
                            <Badge variant="outline">{item.matched_asset_count}</Badge>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  {!loading && items.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={8} className="py-10 text-center text-muted-foreground">
                        {ui("screen.07742d35768080")}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={total}
                onPageChange={changePage}
                onPageSizeChange={changePageSize}
                pageSizeOptions={[10, 20, 50, 100]}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="sources">
          <SourcesPanel />
        </TabsContent>
      </Tabs>

      <EntrySheet id={detailId} onClose={() => setDetailId(null)} onChanged={loadStats} />
      <EntryDialog
        open={createOpen}
        title={ui("screen.ef8082ef4a53e4")}
        onClose={() => setCreateOpen(false)}
        onSubmit={async (body) => {
          await api.kbCreateEntry({ ...body, origin: "manual", kind: body.kind || "methodology" });
          toast.success(ui("screen.fe406e82596b74"));
          setCreateOpen(false);
          loadList(filters, page, pageSize);
          loadStats();
        }}
      />
      <ImportDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onDone={() => {
          setImportOpen(false);
          loadList(filters, page, pageSize);
          loadStats();
        }}
      />
    </div>
  );
}

function StatCard({
  icon,
  label,
  value,
  tone,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  value?: number;
  tone?: string;
  onClick?: () => void;
}) {
  const card = (
    <Card className={cn("gap-1 py-4", onClick && "transition-colors hover:bg-muted/40")}>
      <CardHeader className="px-4">
        <CardDescription>{label}</CardDescription>
        <CardTitle className={cn("flex items-center gap-2 text-2xl tabular-nums", tone)}>
          {icon}
          {value ?? "—"}
        </CardTitle>
      </CardHeader>
    </Card>
  );
  if (!onClick) return card;
  return (
    <button type="button" onClick={onClick} className="text-left">
      {card}
    </button>
  );
}

function MetaRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-muted-foreground text-xs">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function EntrySheet({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { ui } = useUITranslation();
  const [detail, setDetail] = React.useState<KBEntryDetail | null>(null);
  const [picked, setPicked] = React.useState<number[]>([]);
  const [edit, setEdit] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!id) {
      setDetail(null);
      setPicked([]);
      return;
    }
    api
      .kbEntry(id)
      .then((d) => {
        setDetail(d);
        setPicked((d.matched_assets ?? []).map((a) => a.asset_id));
      })
      .catch((e) => toast.error((e as Error).message));
  }, [id]);

  const entry = detail?.entry;
  const reload = () => {
    if (!id) return;
    api.kbEntry(id).then(setDetail).catch((e) => toast.error((e as Error).message));
    onChanged();
  };
  const assets = detail?.matched_assets ?? [];
  const findings = detail?.related_findings ?? [];
  const products = entry?.products ?? [];
  const sources = entry?.source_keys ?? [];
  const references = entry?.references ?? [];

  return (
    <Sheet open={id != null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden bg-background p-0 text-foreground sm:w-[36rem]! sm:max-w-[36rem]!">
        <SheetHeader className="border-b bg-background px-5 py-4 pr-12">
          <SheetTitle className="text-base leading-snug">{entry?.title || ui("screen.801948f7646ffb")}</SheetTitle>
          {entry ? (
            <>
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs">
                  {entry.external_id || entry.nkey}
                </code>
                <StatusBadge domain="severity" value={entry.severity} dot />
                <Badge variant="outline">{kindLabel(entry.kind, ui)}</Badge>
                {entry.actively_exploited && <Badge variant="destructive">{ui("screen.350a4c722f5139")}</Badge>}
                {entry.has_poc && <Badge variant="secondary">{ui("screen.7eab7c80125b34")}</Badge>}
              </div>
              <SheetDescription className="pt-1 text-xs leading-relaxed">{ui(CLUE_KEY)}</SheetDescription>
            </>
          ) : (
            <SheetDescription>{ui("screen.4927a53bcc886a")}</SheetDescription>
          )}
        </SheetHeader>
        <div className="min-h-0 overflow-y-auto px-5 py-4">
          {!entry || !detail ? (
            <p className="text-muted-foreground text-sm">{ui("screen.4927a53bcc886a")}</p>
          ) : (
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{ui("screen.21c04b2eeeb431")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{entry.summary || ui("screen.e0cea5c3049cb8")}</p>
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{ui("screen.86de52d1782037")}</CardTitle>
                </CardHeader>
                <CardContent className="divide-y pt-0">
                  <MetaRow label="CVSS">
                    <span className="tabular-nums">{entry.cvss_score ?? "—"}</span>
                  </MetaRow>
                  <MetaRow label={ui("screen.a488e93d69cc12")}>
                    <span>{sources.length > 0 ? sources.map(sourceLabel).join(" · ") : "—"}</span>
                  </MetaRow>
                  <MetaRow label={ui("screen.aea82737cc0186")}>
                    {products.length > 0 ? (
                      <div className="flex flex-wrap justify-end gap-1">
                        {products.map((product) => (
                          <code key={product} className="max-w-56 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={product}>
                            {product}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </MetaRow>
                  <MetaRow label={ui("screen.9483026652e848")}>
                    <span className="whitespace-pre-wrap">{entry.affected_versions || "—"}</span>
                  </MetaRow>
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{ui("screen.135763ab9cabf1")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {entry.detection_guide ? (
                    <pre className="max-h-64 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {entry.detection_guide}
                    </pre>
                  ) : (
                    <p className="text-muted-foreground text-sm">{ui("screen.fa8bc5e925f9f7")}</p>
                  )}
                </CardContent>
              </Card>
              {entry.remediation && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{ui("screen.dca7a118d8ed67")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <pre className="max-h-48 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {entry.remediation}
                    </pre>
                  </CardContent>
                </Card>
              )}
              {entry.poc_snippet && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{ui("screen.bc83fa538da2d1")}</CardTitle>
                    <CardAction>
                      <CopyButton text={entry.poc_snippet} />
                    </CardAction>
                  </CardHeader>
                  <CardContent>
                    <pre className="max-h-64 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {entry.poc_snippet}
                    </pre>
                  </CardContent>
                </Card>
              )}
              {references.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{ui("screen.c6f305e9b18032")}</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-1">
                    {references.map((ref) => (
                      <a
                        key={ref.url}
                        href={ref.url}
                        target="_blank"
                        rel="noreferrer"
                        className="block truncate text-primary text-sm hover:underline"
                      >
                        {ref.title || ref.url}
                      </a>
                    ))}
                  </CardContent>
                </Card>
              )}
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{ui("screen.237ae85c905776", { v0: assets.length })}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  {assets.map((asset) => (
                    <label key={asset.asset_id} className="flex items-start gap-3 rounded-lg border px-3 py-2 hover:bg-muted/50">
                      <Checkbox
                        className="mt-0.5"
                        checked={picked.includes(asset.asset_id)}
                        onCheckedChange={(checked) =>
                          setPicked((cur) =>
                            checked === true
                              ? cur.includes(asset.asset_id)
                                ? cur
                                : [...cur, asset.asset_id]
                              : cur.filter((x) => x !== asset.asset_id),
                          )
                        }
                      />
                      <span className="min-w-0">
                        <span className="block text-sm">{asset.label}</span>
                        {(asset.matched_tech ?? []).length > 0 && (
                          <span className="text-muted-foreground text-xs">{(asset.matched_tech ?? []).join(", ")}</span>
                        )}
                      </span>
                    </label>
                  ))}
                  {assets.length === 0 && <p className="text-muted-foreground text-sm">{ui("screen.b887c3a69b4051")}</p>}
                </CardContent>
              </Card>
              {findings.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{ui("screen.426f6aadb2d2de")}</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    {findings.map((f) => (
                      <Link
                        key={f.id}
                        href={`/function/findings/detail?id=${f.id}`}
                        className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm hover:bg-muted"
                      >
                        <span className="min-w-0 truncate font-medium">{f.name || f.vulnclass}</span>
                        <StatusBadge domain="severity" value={f.severity} />
                      </Link>
                    ))}
                  </CardContent>
                </Card>
              )}
            </div>
          )}
        </div>
        {entry && (
          <SheetFooter className="mt-0 border-t bg-background px-5 py-3 sm:flex-row sm:justify-end">
            <Button variant="outline" onClick={() => setEdit(true)}>
              {ui("screen.051836569928a9")}
            </Button>
            <Button
              variant="outline"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await api.kbDistillEntry(entry.id);
                  toast.success(ui("screen.d9d2cfb6bb2fba"));
                  reload();
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            >
              {ui("screen.ee92667a857268")}
            </Button>
            <Button
              disabled={busy}
              onClick={async () => {
                if (picked.length === 0) {
                  toast.error(ui("screen.766221ab0ce2ef"));
                  return;
                }
                setBusy(true);
                try {
                  const res = await api.kbCreateVerifyTask(entry.id, picked);
                  toast.success(res.message);
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            >
              {ui("screen.8e7ebf2dadae3a")}
            </Button>
          </SheetFooter>
        )}
        {entry && (
          <EntryDialog
            open={edit}
            title={ui("screen.2d8c735968f1d0")}
            initial={entry}
            onClose={() => setEdit(false)}
            onSubmit={async (body) => {
              await api.kbUpdateEntry(entry.id, body);
              toast.success(ui("screen.1bd91a7d0c53c9"));
              setEdit(false);
              reload();
            }}
          />
        )}
      </SheetContent>
    </Sheet>
  );
}

function EntryDialog({
  open,
  title,
  initial,
  onClose,
  onSubmit,
}: {
  open: boolean;
  title: string;
  initial?: Partial<KBEntry>;
  onClose: () => void;
  onSubmit: (body: Partial<KBEntry>) => Promise<void>;
}) {
  const { ui } = useUITranslation();
  const [titleText, setTitleText] = React.useState("");
  const [summary, setSummary] = React.useState("");
  const [guide, setGuide] = React.useState("");
  const [severity, setSeverity] = React.useState("info");
  const [products, setProducts] = React.useState("");
  const [kind, setKind] = React.useState("methodology");

  React.useEffect(() => {
    if (!open) return;
    setTitleText(initial?.title ?? "");
    setSummary(initial?.summary ?? "");
    setGuide(initial?.detection_guide ?? "");
    setSeverity(initial?.severity || "info");
    setProducts((initial?.products ?? []).join(", "));
    setKind(initial?.kind || "methodology");
  }, [open, initial]);

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{ui("screen.6c74ec1f7af849")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="kb-entry-title">{ui("screen.c3405f8c7d9d39")}</FieldLabel>
            <Input id="kb-entry-title" value={titleText} onChange={(e) => setTitleText(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel htmlFor="kb-entry-summary">{ui("screen.21c04b2eeeb431")}</FieldLabel>
            <Textarea id="kb-entry-summary" value={summary} onChange={(e) => setSummary(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel htmlFor="kb-entry-guide">{ui("screen.135763ab9cabf1")}</FieldLabel>
            <Textarea id="kb-entry-guide" value={guide} onChange={(e) => setGuide(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel htmlFor="kb-entry-products">{ui("screen.9ff5ec04c1a6b9")}</FieldLabel>
            <Input id="kb-entry-products" value={products} onChange={(e) => setProducts(e.target.value)} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel>{ui("screen.ba40014ff496f6")}</FieldLabel>
              <Select value={kind} onValueChange={setKind}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="methodology">{ui("screen.22b9f0b6621280")}</SelectItem>
                  <SelectItem value="checklist">{ui("screen.188bc79127e866")}</SelectItem>
                  <SelectItem value="poc">PoC</SelectItem>
                  <SelectItem value="cve">{ui("screen.b0475a364bcbc5")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel>{ui("screen.33771717380700")}</FieldLabel>
              <Select value={severity} onValueChange={setSeverity}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="info">{ui("screen.f56c6c82203b33")}</SelectItem>
                  <SelectItem value="low">{ui("screen.27a7f42a0afb52")}</SelectItem>
                  <SelectItem value="medium">{ui("screen.36a7c77b623b5a")}</SelectItem>
                  <SelectItem value="high">{ui("screen.4aa71c5705662f")}</SelectItem>
                  <SelectItem value="critical">{ui("screen.73eb0e14e307cd")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          </div>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("screen.2cd0f3be8738a8")}
          </Button>
          <Button
            onClick={() =>
              onSubmit({
                title: titleText,
                summary,
                detection_guide: guide,
                severity,
                kind,
                products: products
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean),
                enabled: true,
              }).catch((e) => toast.error((e as Error).message))
            }
          >
            {ui("screen.a3030bf8f16dc6")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

const REPORT_EXTS = [".pdf", ".docx", ".html", ".htm", ".md", ".markdown", ".txt", ".json"];
const REPORT_UPLOAD_LIMIT = 20 * 1024 * 1024;

type ReportDraft = {
  id: string;
  selected: boolean;
  open: boolean;
  entry: KBEntry;
  productsText: string;
};

function reportKindLabel(kind: string, ui: UITranslate) {
  if (kind === "poc") return "PoC";
  if (kind === "checklist") return ui("screen.28db844d7337cf");
  if (kind === "cve") return ui("screen.b0475a364bcbc5");
  return ui("screen.a6c832c833abda");
}

function splitProducts(value: string) {
  return value
    .split(/[,，]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function acceptReportFiles(list: FileList | File[] | null): File[] {
  if (!list) return [];
  return Array.from(list).filter((file) => REPORT_EXTS.some((ext) => file.name.toLowerCase().endsWith(ext)));
}

function draftWorthSelecting(entry: KBEntry): boolean {
  const poc = entry.poc_snippet?.trim() ?? "";
  const guide = entry.detection_guide?.trim() ?? "";
  return poc.length > 0 || guide.length >= 60;
}

function draftsFrom(entries: KBReportParseResp["entries"]): ReportDraft[] {
  return (entries ?? []).map((entry, index) => ({
    id: `${entry.nkey || "draft"}-${index}`,
    selected: draftWorthSelecting(entry),
    open: false,
    entry: {
      ...entry,
      products: entry.products ?? [],
      severity: entry.severity || "info",
      kind: entry.kind || "methodology",
      origin: entry.origin || "manual",
      distilled: entry.distilled ?? true,
      enabled: entry.enabled ?? true,
    },
    productsText: (entry.products ?? []).join(", "),
  }));
}

function ImportDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const { ui } = useUITranslation();
  const [mode, setMode] = React.useState("upload");
  const [markdown, setMarkdown] = React.useState("");
  const [jsonText, setJsonText] = React.useState("");
  const [useLLM, setUseLLM] = React.useState(true);
  const [files, setFiles] = React.useState<File[]>([]);
  const [dragOver, setDragOver] = React.useState(false);
  const [parsing, setParsing] = React.useState(false);
  const [importing, setImporting] = React.useState(false);
  const [parsed, setParsed] = React.useState(false);
  const [parsedNames, setParsedNames] = React.useState("");
  const [llmNotice, setLlmNotice] = React.useState("");
  const [drafts, setDrafts] = React.useState<ReportDraft[]>([]);
  const fileRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (open) return;
    setMarkdown("");
    setJsonText("");
    setFiles([]);
    setParsing(false);
    setImporting(false);
    setParsed(false);
    setParsedNames("");
    setLlmNotice("");
    setDrafts([]);
    setDragOver(false);
  }, [open]);

  const selectedCount = drafts.filter((d) => d.selected).length;

  const addFiles = (list: FileList | null) => {
    const picked = Array.from(list ?? []);
    const accepted = acceptReportFiles(picked);
    if (picked.length > 0 && accepted.length === 0) {
      toast.error(ui("screen.58dbb2783b38f8"));
      return;
    }
    const next = [...files, ...accepted];
    const total = next.reduce((sum, file) => sum + file.size, 0);
    if (total > REPORT_UPLOAD_LIMIT) {
      toast.error(ui("screen.fcad67aab7b9a7"));
      return;
    }
    setFiles(next);
    setParsed(false);
    setDrafts([]);
  };

  const parseReport = async () => {
    if (files.length === 0) {
      toast.error(ui("screen.6dd838995f6db0"));
      return;
    }
    setParsing(true);
    try {
      const res = await api.parseKBReportFiles(files, useLLM);
      const next = draftsFrom(res.entries);
      setLlmNotice(useLLM && !res.used_llm ? res.llm_error || ui("screen.f002075f90565b") : "");
      setDrafts(next);
      setParsedNames((res.files_processed ?? files.map((file) => file.name)).join("、") || files.map((file) => file.name).join("、"));
      setParsed(true);
      if (next.length === 0) toast(ui("screen.9458a697271642"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setParsing(false);
    }
  };

  const importSelected = async () => {
    const selected = drafts.filter((d) => d.selected);
    if (selected.length === 0) {
      toast.error(ui("screen.7bc59c8ff97863"));
      return;
    }
    setImporting(true);
    try {
      const res = await api.kbImport({
        entries: selected.map((d) => ({
          ...d.entry,
          products: splitProducts(d.productsText),
          origin: d.entry.origin || "manual",
          distilled: d.entry.distilled ?? true,
          enabled: true,
        })),
      });
      toast.success(ui("screen.27cfa3c7a3ed68", { v0: res.imported }));
      onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setImporting(false);
    }
  };

  const importPasted = async () => {
    const pasted = mode === "json" ? jsonText : markdown;
    if (!pasted.trim()) {
      toast.error(ui("screen.2153e072f277af"));
      return;
    }
    setImporting(true);
    try {
      const res = await api.kbImport({ format: mode === "json" ? "json" : "markdown", content: pasted });
      toast.success(ui("screen.27cfa3c7a3ed68", { v0: res.imported }));
      onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setImporting(false);
    }
  };

  const patchDraft = (id: string, patch: Partial<ReportDraft>) => {
    setDrafts((prev) => prev.map((d) => (d.id === id ? { ...d, ...patch } : d)));
  };

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{ui("screen.496757cf28bf42")}</DialogTitle>
          <DialogDescription>{ui("screen.b1e10c83299a8e")}</DialogDescription>
        </DialogHeader>
        <Tabs value={mode} onValueChange={setMode}>
          <TabsList className="w-full">
            <TabsTrigger value="upload">{ui("screen.484bed31654258")}</TabsTrigger>
            <TabsTrigger value="markdown">{ui("screen.8217702eb56a7a")}</TabsTrigger>
            <TabsTrigger value="json">{ui("screen.1f861985ac1172")}</TabsTrigger>
          </TabsList>
          <TabsContent value="upload" className="mt-3">
            {parsed ? (
              <div id="kb-report-preview" className="space-y-3">
                {llmNotice && (
                  <div id="kb-report-llm-notice" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-800 dark:text-amber-200">
                    {llmNotice}
                  </div>
                )}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm">
                    {ui("screen.d2e8044cf5bc13", { v0: parsedNames, v1: drafts.length, v2: selectedCount })}
                  </p>
                  <div className="flex gap-2">
                    <Button type="button" size="sm" variant="outline" onClick={() => setDrafts((prev) => prev.map((d) => ({ ...d, selected: true })))}>
                      {ui("screen.3a5040b68abf75")}
                    </Button>
                    <Button type="button" size="sm" variant="outline" onClick={() => setDrafts((prev) => prev.map((d) => ({ ...d, selected: false })))}>
                      {ui("screen.f4d4bae588c4c0")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setParsed(false);
                        setDrafts([]);
                        setFiles([]);
                        setParsedNames("");
                        setLlmNotice("");
                      }}
                    >
                      {ui("screen.11b7c7173da21d")}
                    </Button>
                  </div>
                </div>
                {drafts.length === 0 ? (
                  <p className="rounded-lg border bg-muted/30 px-3 py-6 text-center text-sm text-muted-foreground">{ui("screen.aab5749a1a352d")}</p>
                ) : (
                  <div className="space-y-2">
                    {drafts.map((draft) => (
                      <ReportDraftCard
                        key={draft.id}
                        draft={draft}
                        onToggle={(selected) => patchDraft(draft.id, { selected })}
                        onOpen={() => patchDraft(draft.id, { open: !draft.open })}
                        onEntry={(patch) => patchDraft(draft.id, { entry: { ...draft.entry, ...patch } })}
                        onProducts={(productsText) => patchDraft(draft.id, { productsText })}
                      />
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <button
                  type="button"
                  onClick={() => fileRef.current?.click()}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragOver(true);
                  }}
                  onDragLeave={() => setDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragOver(false);
                    addFiles(e.dataTransfer.files);
                  }}
                  className={cn(
                    "flex min-h-28 w-full flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-4 py-6 text-sm",
                    dragOver ? "border-primary bg-muted" : "border-border bg-muted/30",
                  )}
                >
                  <UploadIcon className="size-4 text-muted-foreground" />
                  <span>{ui("screen.40e09d634a5db1")}</span>
                </button>
                <input
                  id="kb-report-file"
                  ref={fileRef}
                  type="file"
                  multiple
                  accept={REPORT_EXTS.join(",")}
                  className="hidden"
                  onChange={(e) => {
                    addFiles(e.target.files);
                    e.target.value = "";
                  }}
                />
                {files.length > 0 && (
                  <ul className="space-y-1 text-sm text-muted-foreground">
                    {files.map((file) => (
                      <li key={`${file.name}-${file.size}-${file.lastModified}`}>{file.name}</li>
                    ))}
                  </ul>
                )}
                <div className="flex items-center justify-between gap-3 rounded-lg border bg-muted/30 px-3 py-2">
                  <label htmlFor="kb-report-use-llm" className="text-sm">
                    {ui("screen.5b69439c196bec")}
                  </label>
                  <Switch id="kb-report-use-llm" checked={useLLM} onCheckedChange={setUseLLM} />
                </div>
                {parsing && <p className="text-sm text-muted-foreground">{ui("screen.bcf7ca8b255ae2")}</p>}
              </div>
            )}
          </TabsContent>
          <TabsContent value="markdown" className="mt-3">
            <Field>
              <FieldLabel htmlFor="kb-import-content">{ui("screen.595644dec83ac0")}</FieldLabel>
              <Textarea id="kb-import-content" value={markdown} onChange={(e) => setMarkdown(e.target.value)} className="min-h-40" />
            </Field>
          </TabsContent>
          <TabsContent value="json" className="mt-3">
            <Field>
              <FieldLabel htmlFor="kb-import-json">{ui("screen.40ebc2f122032a")}</FieldLabel>
              <Textarea id="kb-import-json" value={jsonText} onChange={(e) => setJsonText(e.target.value)} className="min-h-40 font-mono" />
            </Field>
          </TabsContent>
        </Tabs>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("screen.2cd0f3be8738a8")}
          </Button>
          {mode === "upload" && parsed ? (
            <Button id="kb-report-confirm" disabled={importing || selectedCount === 0} onClick={() => void importSelected()}>
              {ui("screen.8bed665ad35407", { v0: selectedCount })}
            </Button>
          ) : mode === "upload" ? (
            <Button id="kb-report-parse" disabled={parsing || files.length === 0} onClick={() => void parseReport()}>
              {parsing ? ui("screen.bcf7ca8b255ae2") : ui("screen.63ae402be109b6")}
            </Button>
          ) : (
            <Button disabled={importing} onClick={() => void importPasted()}>
              {ui("screen.576d81bb0631b1")}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ReportDraftCard({
  draft,
  onToggle,
  onOpen,
  onEntry,
  onProducts,
}: {
  draft: ReportDraft;
  onToggle: (selected: boolean) => void;
  onOpen: () => void;
  onEntry: (patch: Partial<KBEntry>) => void;
  onProducts: (value: string) => void;
}) {
  const { ui } = useUITranslation();
  const products = splitProducts(draft.productsText);
  return (
    <div data-testid="kb-report-card" className="rounded-lg border bg-muted/30 p-3">
      <div className="flex items-start gap-2">
        <Checkbox checked={draft.selected} onCheckedChange={(value) => onToggle(value === true)} aria-label={ui("screen.48522d5b9b4738", { v0: draft.entry.title })} />
        {draft.entry.severity && draft.entry.severity !== "info" ? (
          <StatusBadge domain="severity" value={draft.entry.severity} />
        ) : (
          <Badge variant="outline">{ui("screen.e7028601e7da79")}</Badge>
        )}
        <span className="text-xs text-muted-foreground">{reportKindLabel(draft.entry.kind, ui)}</span>
        {draft.entry.poc_snippet?.trim() && <Badge variant="outline">{ui("screen.7eab7c80125b34")}</Badge>}
        <div className="min-w-0 flex-1">
          <div className="font-medium">{draft.entry.title}</div>
          {products.length > 0 && (
            <div className="mt-1 flex flex-wrap gap-1">
              {products.map((product) => (
                <Badge key={product} variant="secondary">
                  {product}
                </Badge>
              ))}
            </div>
          )}
          {draft.entry.summary && <p className="mt-1 line-clamp-2 text-sm text-muted-foreground">{draft.entry.summary}</p>}
          {draft.entry.poc_snippet?.trim() && (
            <pre className="mt-2 max-h-24 overflow-auto rounded-md bg-muted px-2 py-1 font-mono text-xs whitespace-pre-wrap">{draft.entry.poc_snippet}</pre>
          )}
        </div>
        <Button type="button" size="sm" variant="ghost" onClick={onOpen}>
          {draft.open ? ui("screen.afd4b783536b82") : ui("screen.7f56c9d45afd2b")}
        </Button>
      </div>
      {draft.open && (
        <div className="mt-3 grid gap-3">
          <Field>
            <FieldLabel>{ui("screen.c3405f8c7d9d39")}</FieldLabel>
            <Input value={draft.entry.title} onChange={(e) => onEntry({ title: e.target.value })} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field>
              <FieldLabel>{ui("screen.ba40014ff496f6")}</FieldLabel>
              <Select value={draft.entry.kind || "methodology"} onValueChange={(kind) => onEntry({ kind })}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="poc">PoC</SelectItem>
                    <SelectItem value="methodology">{ui("screen.a6c832c833abda")}</SelectItem>
                    <SelectItem value="checklist">{ui("screen.28db844d7337cf")}</SelectItem>
                    <SelectItem value="cve">{ui("screen.b0475a364bcbc5")}</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel>{ui("screen.33771717380700")}</FieldLabel>
              <Select value={draft.entry.severity || "info"} onValueChange={(severity) => onEntry({ severity })}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="info">{ui("screen.f56c6c82203b33")}</SelectItem>
                    <SelectItem value="low">{ui("screen.27a7f42a0afb52")}</SelectItem>
                    <SelectItem value="medium">{ui("screen.36a7c77b623b5a")}</SelectItem>
                    <SelectItem value="high">{ui("screen.4aa71c5705662f")}</SelectItem>
                    <SelectItem value="critical">{ui("screen.73eb0e14e307cd")}</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          </div>
          <Field>
            <FieldLabel>{ui("screen.9ff5ec04c1a6b9")}</FieldLabel>
            <Input value={draft.productsText} onChange={(e) => onProducts(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel>{ui("screen.135763ab9cabf1")}</FieldLabel>
            <Textarea value={draft.entry.detection_guide ?? ""} onChange={(e) => onEntry({ detection_guide: e.target.value })} className="min-h-24" />
          </Field>
          <Field>
            <FieldLabel>PoC</FieldLabel>
            <Textarea value={draft.entry.poc_snippet ?? ""} onChange={(e) => onEntry({ poc_snippet: e.target.value })} className="min-h-24 font-mono" />
          </Field>
          <Field>
            <FieldLabel>{ui("screen.dca7a118d8ed67")}</FieldLabel>
            <Textarea value={draft.entry.remediation ?? ""} onChange={(e) => onEntry({ remediation: e.target.value })} className="min-h-20" />
          </Field>
        </div>
      )}
    </div>
  );
}

function cfgStr(cfg: Record<string, unknown> | undefined, key: string): string {
  const value = cfg?.[key];
  if (typeof value === "string" || typeof value === "number") return String(value);
  return "";
}

function runDuration(run: KBSyncRun, ui: UITranslate): string {
  if (!run.finished_at) return ui("screen.dc9591e56d502b");
  const ms = new Date(run.finished_at).getTime() - new Date(run.started_at).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const sec = Math.round(ms / 1000);
  if (sec < 60) return ui("screen.f44035e7b55938", { v0: sec });
  return ui("screen.8e97467fb5ee30", { v0: Math.floor(sec / 60), v1: sec % 60 });
}

function SourcesPanel() {
  const { ui } = useUITranslation();
  const [sources, setSources] = React.useState<KBSource[]>([]);
  const [runs, setRuns] = React.useState<KBSyncRun[]>([]);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [purging, setPurging] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .kbSources()
      .then((res) => setSources(res.sources ?? []))
      .catch((e) => toast.error((e as Error).message));
    api
      .kbSyncRuns()
      .then((res) => setRuns(res.runs ?? []))
      .catch((e) => toast.error((e as Error).message));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const purgeHollow = async () => {
    setPurging(true);
    try {
      const res = await api.kbPurgeHollow();
      toast.success(res.purged_count > 0 ? ui("screen.df587e91e78393", { v0: res.purged_count }) : ui("screen.f06f2f64cf850b"));
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setPurging(false);
    }
  };

  return (
    <div className="space-y-4">
      <Card className="gap-0 overflow-hidden py-0">
        <CardHeader className="border-b py-4">
          <CardTitle className="text-base">{ui("screen.6e7d98619449fa")}</CardTitle>
          <CardDescription>{ui("screen.1c9221a7286a33")}</CardDescription>
          <CardAction className="flex items-center gap-2">
            <Button size="sm" variant="outline" disabled={purging} onClick={() => void purgeHollow()}>
              {purging ? ui("screen.f6c7f969c8cdf5") : ui("screen.4a8507676733e9")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => setCreateOpen(true)}>
              {ui("screen.5d82a944088c45")}
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="divide-y px-0">
          {sources.map((src) => (
            <SourceCard key={src.id} src={src} onChanged={load} />
          ))}
          {sources.length === 0 && <p className="px-4 py-8 text-center text-muted-foreground text-sm">{ui("screen.44319476b94f0e")}</p>}
        </CardContent>
      </Card>
      <CreateSourceDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onDone={() => {
          setCreateOpen(false);
          load();
        }}
      />
      <Card className="gap-0 overflow-hidden py-0">
        <CardHeader className="border-b py-4">
          <CardTitle className="text-base">{ui("screen.e1836d29eee89f")}</CardTitle>
        </CardHeader>
        <CardContent className="px-0">
          <Table className="table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-[18%]">{ui("screen.f4e2ebc162b202")}</TableHead>
                <TableHead>{ui("screen.6320b4a8722a85")}</TableHead>
                <TableHead>{ui("screen.82f8720f84a11b")}</TableHead>
                <TableHead>{ui("screen.e77e3d58b0dcff")}</TableHead>
                <TableHead>{ui("screen.0bc1fb72ae1be5")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {runs.map((run) => (
                <TableRow key={run.id}>
                  <TableCell className="overflow-hidden font-medium">
                    <span className="block truncate" title={run.source_key}>
                      {sourceLabel(run.source_key || String(run.source_id))}
                    </span>
                  </TableCell>
                  <TableCell>
                    <SyncStatusBadge status={run.status} />
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {run.fetched_count} / {run.upserted_count} / {run.merged_count} / {run.skipped_count ?? 0}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">{runDuration(run, ui)}</TableCell>
                  <TableCell className="overflow-hidden text-destructive text-xs" title={run.error}>
                    <span className="block truncate">{run.error || "—"}</span>
                  </TableCell>
                </TableRow>
              ))}
              {runs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    {ui("screen.e6b4e552816868")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

function SourceCard({ src, onChanged }: { src: KBSource; onChanged: () => void }) {
  const { ui } = useUITranslation();
  const [open, setOpen] = React.useState(false);
  const [hours, setHours] = React.useState("24");
  const [minSev, setMinSev] = React.useState("");
  const [sinceDays, setSinceDays] = React.useState("");
  const [feedURL, setFeedURL] = React.useState("");
  const [repoURL, setRepoURL] = React.useState("");
  const [branch, setBranch] = React.useState("main");
  const [repoPath, setRepoPath] = React.useState("");
  const [pageLimit, setPageLimit] = React.useState("");
  const [distill, setDistill] = React.useState(false);
  const [apiKey, setApiKey] = React.useState("");
  const windowed = src.kind === "nvd" || src.kind === "ghsa";
  const feed = src.kind === "avd" || src.kind === "seebug" || src.kind === "rss";
  const git = src.kind === "git_markdown";

  React.useEffect(() => {
    setHours(String(Math.max(1, Math.round((src.sync_interval_sec || 86400) / 3600))));
    setMinSev(cfgStr(src.config, "min_severity") || "high");
    setSinceDays(cfgStr(src.config, "since_days") || "120");
    setFeedURL(cfgStr(src.config, "feed_url"));
    setRepoURL(cfgStr(src.config, "repo_url"));
    setBranch(cfgStr(src.config, "branch") || "main");
    setRepoPath(cfgStr(src.config, "path"));
    setPageLimit(cfgStr(src.config, "page_limit") || "3");
    setDistill(src.config?.distill === true);
    setApiKey("");
  }, [src]);

  const save = async () => {
    const config: Record<string, unknown> = { ...(src.config ?? {}) };
    delete config.api_key;
    config.distill = distill;
    if (windowed) {
      config.min_severity = minSev || "high";
      config.since_days = Number(sinceDays) || 120;
    }
    if (feed) config.feed_url = feedURL.trim();
    if (src.kind === "avd") config.page_limit = Number(pageLimit) || 3;
    if (git) {
      config.repo_url = repoURL.trim();
      config.branch = branch.trim() || "main";
      config.path = repoPath.trim();
    }
    if (apiKey.trim()) config.api_key = apiKey.trim();
    try {
      await api.kbUpdateSource(src.id, {
        name: src.name,
        enabled: src.enabled,
        sync_interval_sec: Math.max(1, Number(hours) || 24) * 3600,
        config,
      });
      toast.success(ui("screen.6b14bb0abb4ebd"));
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{src.name}</span>
            <Badge variant="outline">{SOURCE_KIND[src.kind] || src.kind}</Badge>
            <SyncStatusBadge status={src.last_status} />
            {src.builtin && <Badge variant="secondary">{ui("screen.95e35aabd9a9ff")}</Badge>}
            {src.enrich_only && <Badge variant="outline">{ui("screen.7ae803cabe6bc5")}</Badge>}
          </div>
          <p className="mt-1 truncate text-muted-foreground text-xs" title={src.last_error || undefined}>
            <span className="tabular-nums">{ui("screen.51622dc501a2a4", { v0: src.entry_count })}</span>
            {src.enrich_only ? <span> {ui("screen.d5638260153fc5")}</span> : null}
            {src.last_error ? <span className="text-destructive"> · {src.last_error}</span> : null}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Switch
            checked={src.enabled}
            aria-label={ui("screen.57077dfa6a7ef1", { v0: src.name })}
            onCheckedChange={async (enabled) => {
              try {
                await api.kbUpdateSource(src.id, {
                  name: src.name,
                  enabled,
                  sync_interval_sec: src.sync_interval_sec,
                  config: src.config,
                });
                onChanged();
              } catch (e) {
                toast.error((e as Error).message);
              }
            }}
          />
          <Button size="sm" variant="outline" onClick={() => setOpen((v) => !v)}>
            {open ? ui("screen.afd4b783536b82") : ui("screen.148d195e21b05d")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={async () => {
              try {
                const res = await api.kbSyncSource(src.id);
                toast.success(res.status === "running" ? ui("screen.6b5e42f1d9e2bc") : ui("screen.adeaf107382dab"));
              } catch (e) {
                toast.error((e as Error).message);
              }
            }}
          >
            {ui("screen.dcfe516d1114e1")}
          </Button>
          {!src.builtin && (
            <Button
              size="sm"
              variant="ghost"
              onClick={async () => {
                try {
                  await api.kbDeleteSource(src.id);
                  onChanged();
                } catch (e) {
                  toast.error((e as Error).message);
                }
              }}
            >
              {ui("screen.2f9daa828907b9")}
            </Button>
          )}
        </div>
      </div>
      {open && (
        <FieldGroup className="mt-4 border-t pt-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor={`kb-hours-${src.id}`}>{ui("screen.b5e5abbd06c937")}</FieldLabel>
              <Input id={`kb-hours-${src.id}`} value={hours} onChange={(e) => setHours(e.target.value)} />
            </Field>
            {windowed && (
              <>
                <Field>
                  <FieldLabel>{ui("screen.d8c7e35ea0f67a")}</FieldLabel>
                  <Select value={minSev} onValueChange={setMinSev}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="critical">{ui("screen.73eb0e14e307cd")}</SelectItem>
                      <SelectItem value="high">{ui("screen.4aa71c5705662f")}</SelectItem>
                      <SelectItem value="medium">{ui("screen.36a7c77b623b5a")}</SelectItem>
                      <SelectItem value="low">{ui("screen.27a7f42a0afb52")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor={`kb-days-${src.id}`}>{ui("screen.4ec19a85a018d2")}</FieldLabel>
                  <Input id={`kb-days-${src.id}`} value={sinceDays} onChange={(e) => setSinceDays(e.target.value)} />
                </Field>
              </>
            )}
            {feed && (
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor={`kb-feed-${src.id}`}>Feed URL</FieldLabel>
                <Input id={`kb-feed-${src.id}`} value={feedURL} onChange={(e) => setFeedURL(e.target.value)} />
              </Field>
            )}
            {src.kind === "avd" && (
              <Field>
                <FieldLabel htmlFor={`kb-pages-${src.id}`}>{ui("screen.065b0697e8774c")}</FieldLabel>
                <Input id={`kb-pages-${src.id}`} value={pageLimit} onChange={(e) => setPageLimit(e.target.value)} />
              </Field>
            )}
            {git && (
              <>
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor={`kb-repo-${src.id}`}>{ui("screen.47adf23deb0847")}</FieldLabel>
                  <Input
                    id={`kb-repo-${src.id}`}
                    value={repoURL}
                    placeholder="https://github.com/org/repo"
                    onChange={(e) => setRepoURL(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor={`kb-branch-${src.id}`}>{ui("screen.a251448a845f06")}</FieldLabel>
                  <Input id={`kb-branch-${src.id}`} value={branch} onChange={(e) => setBranch(e.target.value)} />
                </Field>
                <Field>
                  <FieldLabel htmlFor={`kb-path-${src.id}`}>{ui("screen.77e1ea5c5688ee")}</FieldLabel>
                  <Input id={`kb-path-${src.id}`} value={repoPath} onChange={(e) => setRepoPath(e.target.value)} />
                </Field>
              </>
            )}
            {(windowed || src.kind === "nuclei") && (
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor={`kb-key-${src.id}`}>API Key{src.api_key_set ? ui("screen.1eb66e5bce25da") : ""}</FieldLabel>
                <Input id={`kb-key-${src.id}`} type="password" value={apiKey} autoComplete="off" onChange={(e) => setApiKey(e.target.value)} />
              </Field>
            )}
          </div>
          <Field orientation="horizontal">
            <Switch id={`kb-distill-${src.id}`} checked={distill} onCheckedChange={setDistill} />
            <FieldLabel htmlFor={`kb-distill-${src.id}`}>{ui("screen.870f3900719102")}</FieldLabel>
          </Field>
          <div>
            <Button size="sm" onClick={() => void save()}>
              {ui("screen.6e584e3d5ce64a")}
            </Button>
          </div>
        </FieldGroup>
      )}
    </div>
  );
}

function CreateSourceDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const { ui } = useUITranslation();
  const [key, setKey] = React.useState("");
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState("git_markdown");
  const [target, setTarget] = React.useState("");
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{ui("screen.5d82a944088c45")}</DialogTitle>
          <DialogDescription>{ui("screen.36235883d6b4a2")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="kb-source-key">{ui("screen.c2cb12bcffe1d4")}</FieldLabel>
            <Input id="kb-source-key" value={key} onChange={(e) => setKey(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel htmlFor="kb-source-name">{ui("screen.d44e9b3d3b31d3")}</FieldLabel>
            <Input id="kb-source-name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field>
            <FieldLabel>{ui("screen.ba40014ff496f6")}</FieldLabel>
            <Select value={kind} onValueChange={setKind}>
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="git_markdown">Git Markdown</SelectItem>
                <SelectItem value="rss">RSS</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Field>
            <FieldLabel htmlFor="kb-source-target">{kind === "rss" ? "Feed URL" : ui("screen.47adf23deb0847")}</FieldLabel>
            <Input id="kb-source-target" value={target} onChange={(e) => setTarget(e.target.value)} />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("screen.2cd0f3be8738a8")}
          </Button>
          <Button
            onClick={async () => {
              try {
                const config = kind === "rss" ? { feed_url: target.trim() } : { repo_url: target.trim(), branch: "main", path: "" };
                await api.kbCreateSource({
                  key: key.trim(),
                  name: name.trim() || key.trim(),
                  kind,
                  enabled: kind === "rss" || target.trim() !== "",
                  sync_interval_sec: 86400,
                  config,
                });
                toast.success(ui("screen.889839915c3f4b"));
                onDone();
              } catch (e) {
                toast.error((e as Error).message);
              }
            }}
          >
            {ui("screen.7a8a11ead50742")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
