"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { kbApi as api } from "@/lib/kb-api";
import type { FindingDistillDraft, FindingDistillPreview, FindingKBEntry } from "@/lib/types";

// 存 key 而非译文：模块级缓存会让语言切换后标签停留在旧语言。
const KINDS = [
  { value: "poc", labelKey: "screen.b83ca400e948e1" },
  { value: "methodology", labelKey: "screen.66ac241bd7bcba" },
  { value: "checklist", labelKey: "screen.28db844d7337cf" },
];

const SEVERITIES = [
  { value: "critical", labelKey: "screen.73eb0e14e307cd" },
  { value: "high", labelKey: "screen.b1c27820fec23e" },
  { value: "medium", labelKey: "screen.a567bdaa11367f" },
  { value: "low", labelKey: "screen.aa9e366f68d3d0" },
  { value: "info", labelKey: "screen.f56c6c82203b33" },
];

function splitProducts(text: string) {
  return text
    .split(/[,，]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function FindingDistillSheet({
  findingId,
  open,
  onOpenChange,
  onSaved,
}: {
  findingId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [notes, setNotes] = React.useState("");
  const [preview, setPreview] = React.useState<FindingDistillPreview | null>(null);
  const [draft, setDraft] = React.useState<FindingDistillDraft | null>(null);
  const [products, setProducts] = React.useState("");
  const [mode, setMode] = React.useState<"enrich_existing" | "new_entry">("new_entry");
  const [target, setTarget] = React.useState(0);

  const applyPreview = React.useCallback((next: FindingDistillPreview) => {
    const linked = next.linked_kb_entries ?? [];
    setPreview(next);
    setDraft(next.draft);
    setProducts((next.draft.products ?? []).join(", "));
    setMode(next.suggested_mode === "enrich_existing" && linked.length > 0 ? "enrich_existing" : "new_entry");
    const preferred = next.target_kb_id && next.target_kb_id > 0 ? next.target_kb_id : linked[0]?.id ?? 0;
    setTarget(preferred);
  }, []);

  const loadPreview = React.useCallback(
    async (extra: string, targetID: number) => {
      setLoading(true);
      try {
        const next = await api.distillFindingPreview(findingId, {
          extra_notes: extra.trim() || undefined,
          target_kb_id: targetID > 0 ? targetID : undefined,
        });
        applyPreview(next);
      } catch (e) {
        toast.error(ui("screen.983cc6a864dfd1") + (e as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [applyPreview, findingId],
  );

  React.useEffect(() => {
    if (!open) return;
    setNotes("");
    void loadPreview("", 0);
  }, [open, findingId, loadPreview]);

  const linked = preview?.linked_kb_entries ?? [];
  const trafficCount = preview?.redacted_traffic_count ?? 0;

  const patch = (part: Partial<FindingDistillDraft>) => {
    setDraft((cur) => (cur ? { ...cur, ...part } : cur));
  };

  const save = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const res = await api.distillFindingKB(findingId, {
        mode,
        target_kb_id: mode === "enrich_existing" ? target : undefined,
        draft: { ...draft, products: splitProducts(products), suggested_mode: mode },
      });
      toast.success(liveUI("screen.8aa78720172981", { v0: res.entry.title || liveUI("screen.72e0fa874a76e3") }));
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(ui("screen.bfabc7837ea6bf") + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden bg-background p-0 text-foreground sm:w-[36rem]! sm:max-w-[36rem]!">
        <SheetHeader className="border-b bg-background px-5 py-4 pr-12">
          <SheetTitle className="text-base">{ui("screen.82518f88c6ce65")}</SheetTitle>
          <SheetDescription className="text-xs leading-relaxed">
            {trafficCount > 0
              ? ui("screen.f1e61782b56bb0", { v0: trafficCount })
              : ui("screen.c4a43d4c059630")}
          </SheetDescription>
        </SheetHeader>
        <div className="min-h-0 space-y-4 overflow-y-auto px-5 py-4">
          {loading && !draft ? <p className="text-muted-foreground text-sm">{ui("screen.af854ffe6404d0")}</p> : null}
          {draft ? (
            <>
              {linked.length > 0 ? (
                <div className="space-y-2">
                  <Label>{ui("screen.3db7eec765ceab")}</Label>
                  <RadioGroup value={mode} onValueChange={(value) => setMode(value as "enrich_existing" | "new_entry")}>
                    <label className="flex items-center gap-2 text-sm">
                      <RadioGroupItem value="enrich_existing" />
                      {ui("screen.ac9222f371bcb0")}
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <RadioGroupItem value="new_entry" />
                      {ui("screen.b8fa7c54ab03dc")}
                    </label>
                  </RadioGroup>
                  {mode === "enrich_existing" ? (
                    <Select value={String(target || linked[0].id)} onValueChange={(value) => setTarget(Number(value))}>
                      <SelectTrigger>
                        <SelectValue placeholder={ui("screen.1ae641f5aa6650")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {linked.map((entry) => (
                            <SelectItem key={entry.id} value={String(entry.id)}>
                              {entryLabel(entry)}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  ) : null}
                </div>
              ) : null}
              <Field label={ui("screen.85e5ec26ad37c2")}>
                <Input value={draft.title} onChange={(e) => patch({ title: e.target.value })} />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label={ui("screen.db8e49498b14c8")}>
                  <Select value={draft.kind || "methodology"} onValueChange={(value) => patch({ kind: value })}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {KINDS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {ui(item.labelKey)}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
                <Field label={ui("screen.2e21284b7229e6")}>
                  <Select value={draft.severity || "info"} onValueChange={(value) => patch({ severity: value })}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {SEVERITIES.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {ui(item.labelKey)}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              </div>
              <Field label={ui("screen.5600494fad709b")}>
                <Input value={draft.vulnclass} onChange={(e) => patch({ vulnclass: e.target.value })} />
              </Field>
              <Field label={ui("screen.edb46fb977ce1e")}>
                <Input value={products} onChange={(e) => setProducts(e.target.value)} placeholder={ui("screen.5a9d403c570531")} />
              </Field>
              <Field label={ui("screen.0ff689da4504a1")}>
                <Textarea value={draft.summary} onChange={(e) => patch({ summary: e.target.value })} rows={3} />
              </Field>
              <Field label={ui("screen.ffa652c2da2b25")}>
                <Textarea value={draft.detection_guide} onChange={(e) => patch({ detection_guide: e.target.value })} rows={6} />
              </Field>
              <Field label={ui("screen.351a009d00f3ac")}>
                <Textarea value={draft.poc_snippet} onChange={(e) => patch({ poc_snippet: e.target.value })} rows={6} className="font-mono text-xs" />
              </Field>
              <Field label={ui("screen.dca7a118d8ed67")}>
                <Textarea value={draft.remediation} onChange={(e) => patch({ remediation: e.target.value })} rows={3} />
              </Field>
              <Field label={ui("screen.6f3ebd2d3e8762")}>
                <Textarea
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  rows={3}
                  placeholder={ui("screen.f4ec8ad104ade3")}
                />
              </Field>
            </>
          ) : null}
        </div>
        <SheetFooter className="mt-0 border-t bg-background px-5 py-3 sm:flex-row sm:justify-end">
          <Button variant="outline" disabled={loading || saving || !findingId} onClick={() => void loadPreview(notes, target)}>
            {loading ? ui("screen.c475ee24a58643") : ui("screen.9f439f566337ac")}
          </Button>
          <Button disabled={loading || saving || !draft} onClick={() => void save()}>
            {saving ? ui("screen.e6172f1efa346c") : ui("screen.f1f3965f60804a")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

function entryLabel(entry: FindingKBEntry) {
  return entry.external_id ? `${entry.external_id} ${entry.title}` : entry.title;
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1.5">
      <Label className="text-muted-foreground text-xs">{label}</Label>
      {children}
    </div>
  );
}
