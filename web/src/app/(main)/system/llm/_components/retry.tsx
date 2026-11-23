"use client";

// LLM RetryConfiguration Total用件: 五层Retry各自 'timescount + 间隔'.
//
// 五层从内到外: 建连(SDK) → 空Response(SDK) → 同 provider 安全窗口 → Polling Circuit Breaker → Re-run Intent.
// before三层跟着Endpoint走, 所withEveryModel configuration都能覆盖全局Default；after两层是进程级 , only全局一份.
//
// allInput都遵循同一套'leave blank = 不Configuration'语义, Withafter端 db.RetryRule 一致: 
//   timescount   空/0 = uses the built-in default | -1 = Close这层Retry | >0 = 用这timescount
//   间隔   空/0 = 用这层原本 指count退避 | >0 = 改用这固定毫Second间隔

import * as React from "react";

import { Loader2Icon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { LLMRetryOverride, LLMRetryPolicy, LLMRetryRule } from "@/lib/types";

export const ZERO_RULE: LLMRetryRule = { attempts: 0, interval_ms: 0 };
export const ZERO_OVERRIDE: LLMRetryOverride = {
  connect: ZERO_RULE,
  empty: ZERO_RULE,
  stream: ZERO_RULE,
};
const ZERO_POLICY: LLMRetryPolicy = {
  ...ZERO_OVERRIDE,
  breaker: ZERO_RULE,
  intent: ZERO_RULE,
};

type LayerMeta = {
  title: string;
  /** 这层Retrysend生at哪, 由谁执line */
  where: string;
  /** 什么样 Error会走到这层——具体到Status Code, 别让人猜 */
  trigger: string;
  /** 长得像但【不】走这层 Error, 省得填了没反应还withas是 bug */
  skips?: string;
  desc: string;
  attemptsLabel: string;
  /** timescountleave blank时 Default Value, 用at占位符 */
  defAttempts: number;
  /** 间隔leave blank时 DefaultPolicy, 用at占位符 */
  defInterval: string;
  /** enter -1 for unlimited count  includes义 */
  offHint: string;
};

export const RETRY_LAYERS = {
  connect: {
    title: "Reconnect attempt",
    where: "SDK · Getting 200 response",
    trigger:
      "Connection reset / read-write timeout / DNS failure, or HTTP 408, 429, 500, 502, 503, 504.",
    skips: "Other status codes (400/401/403/404/413/422, etc.) are deterministic rejections; retries fail identically, so we throw them up immediately.",
    desc: "Resend the exact same request. Once streaming starts (200 received), disconnecting mid-stream is handled elsewhere.",
    attemptsLabel: "Retry Count",
    defAttempts: 3,
    defInterval: "0.5s→1s→2s exponential (capped at 8s)",
    offHint: "-1 = no retries, fail immediately",
  },
  empty: {
    title: "Empty response retry",
    where: "SDK · openai format only",
    trigger:
      "HTTP 200 with finish_reason as normal stop, but zero content blocks in the full response—gateway empty frames, lost thinking fields, or sampling hiccups all look like this.",
    skips: "Entries without content due to max_tokens truncation are excluded (requires raising output limits; re-submitting will hit the same cutoff again).",
    desc: "Resending the full prompt is expensive for long contexts; keep the count modest.",
    attemptsLabel: "Retry Count",
    defAttempts: 2,
    defInterval: "0.5s→1s→2s exponential (capped at 8s)",
    offHint: "-1 = empty response returned as-is",
  },
  stream: {
    title: "Retry with same provider security window",
    where: "Project · Pre-Delivery Output",
    trigger:
      "Issues occur after stream is established (200 received): mid-connection drop, provider overloaded, 429/5xx events within stream—before any token reaches the caller.",
    skips:
      "Exhausted quota (402 / insufficient_quota, switch via polling), context too long (413 / context length, compress), and deterministic rejections 400/401/403/404/422 never retry.",
    desc: "Replay the same request on the same configuration. Since no output has been delivered yet, replaying won't duplicate model outputs or tool executions.",
    attemptsLabel: "Retry Count",
    defAttempts: 2,
    defInterval: "0.5s→1s exponential (capped at 4s)",
    offHint: "-1 = bypass stream, delegate directly to outer intent rerun",
  },
  breaker: {
    title: "Polling Circuit Breaker",
    where: "Project · Process-level, single global instance",
    trigger:
      "Circuit breaker triggers on threshold of transient failures (429, 5xx, network errors); deterministic failures (402, 401/403, 404 for missing model) trigger immediately without threshold.",
    skips: "Success once resets the counter, so occasional misconfigurations won't slowly accumulate to a circuit breaker.",
    desc: "Circuit breaker tripped; entering cooldown. Polling skips this config during cooldown. State persisted; survives restart.",
    attemptsLabel: "Circuit breaker after consecutive failures.",
    defAttempts: 3,
    defInterval: "1min → 5min → 30min gradient",
    offHint: "-1 = instant failure, never circuit-break (deterministic failures still break)",
  },
  intent: {
    title: "Re-run Intent",
    where: "Project · Process-level, single global instance",
    trigger:
      "Early layers failed to catch it: worker ended with model_error—inner retries exhausted, or stream started delivering output before dropping (replay unsafe at that point; must retry the whole chunk).",
    skips: "Quota exhausted; handled via polling/config refresh, not re-run here. Task paused/terminated/cleanup: yield immediately, no backoff cost.",
    desc: "Re-run the entire intent from the top. As the outermost layer, a single re-run multiplies the execution counts of all nested layers.",
    attemptsLabel: "Re-run Count",
    defAttempts: 2,
    defInterval: "Fixed 3s",
    offHint: "-1 = no re-run; intent directly marked blocked",
  },
} satisfies Record<string, LayerMeta>;

type LayerKey = keyof typeof RETRY_LAYERS;

/** 毫Second 人话, 只用atatInput框旁边回显, 免得count零. */
function humanMs(ms: number) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${Number((ms / 1000).toFixed(2))}s`;
  return `${Number((ms / 60_000).toFixed(2))}min`;
}

/** 受控countcharInput: 空串 ↔ 0, medium间态 ("-", "1e")原样留at本地, 不打扰父级. */
function NumField({
  id,
  value,
  onChange,
  placeholder,
  min,
}: {
  id: string;
  value: number;
  onChange: (n: number) => void;
  placeholder: string;
  min: number;
}) {
  const [text, setText] = React.useState(value === 0 ? "" : String(value));
  // 父级换了一整套值 (读fetch到Policy, 切换Configuration)时跟上；自己敲char时Won't走到这里, 
  // 因as那时 value 已viaEquals本地文本 parse after 结果.
  React.useEffect(() => {
    const incoming = value === 0 ? "" : String(value);
    setText((cur) => (Number(cur || 0) === value ? cur : incoming));
  }, [value]);
  return (
    <Input
      id={id}
      type="number"
      min={min}
      className="w-28 shrink-0"
      value={text}
      placeholder={placeholder}
      onChange={(e) => {
        setText(e.target.value);
        const n = Number(e.target.value);
        onChange(e.target.value.trim() === "" || !Number.isFinite(n) ? 0 : Math.trunc(n));
      }}
    />
  );
}

/** 一层Retry 两旋钮.idPrefix 用来at同一pageOut现多times时保住 label   htmlFor. */
export function RetryRuleFields({
  layer,
  idPrefix,
  value,
  onChange,
  compact,
}: {
  layer: LayerKey;
  idPrefix: string;
  value: LLMRetryRule;
  onChange: (r: LLMRetryRule) => void;
  /** true = Configuration抽屉里 紧凑版: 省掉ExpandDescription, 只留'什么Error会走到这层'这一句 */
  compact?: boolean;
}) {
  const meta = RETRY_LAYERS[layer];
  const human = humanMs(value.interval_ms);
  return (
    <div className={compact ? "grid gap-2" : "grid gap-3 rounded-lg border p-3"}>
      <div className="grid gap-0.5">
        <div className="flex flex-wrap items-baseline gap-2">
          <Label className="text-sm">{meta.title}</Label>
          <span className="text-muted-foreground text-xs">{meta.where}</span>
        </div>
        {/* 哪些Error会走到这层, 具体到Status Code——填了旋钮却看不到效果, 多半是Error压根不落at这层. */}
        <p className="text-muted-foreground text-xs">
          <span className="font-medium text-foreground">Trigger</span>: {meta.trigger}
        </p>
        {!compact && meta.skips && (
          <p className="text-muted-foreground text-xs">
            <span className="font-medium text-foreground">Skip Layer</span>: {meta.skips}
          </p>
        )}
        {!compact && <p className="text-muted-foreground text-xs">{meta.desc}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-n`} className="text-muted-foreground text-xs">
            {meta.attemptsLabel}
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-n`}
            min={-1}
            value={value.attempts}
            placeholder={`Default ${meta.defAttempts}`}
            onChange={(n) => onChange({ ...value, attempts: n })}
          />
        </div>
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-ms`} className="text-muted-foreground text-xs">
            interval (ms)
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-ms`}
            min={0}
            value={value.interval_ms}
            placeholder="Default Backoff"
            onChange={(n) => onChange({ ...value, interval_ms: n })}
          />
          <span className="text-muted-foreground text-xs">{human ? `Fixed ${human}` : meta.defInterval}</span>
        </div>
      </div>
      {!compact && <p className="text-muted-foreground text-xs">leave blank = use default；{meta.offHint}.</p>}
    </div>
  );
}

/** Model configuration抽屉里 三层覆盖 (跟着Endpoint走 那三层). */
export function ProfileRetryFields({
  value,
  onChange,
}: {
  value: LLMRetryOverride;
  onChange: (o: LLMRetryOverride) => void;
}) {
  return (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">Retry Override</Label>
        <p className="text-muted-foreground text-xs">
          only takes effect for this configuration, overriding'Retry & Backoff'the global default. Every blank field = Follow global；enter -1 for unlimited count = Aboutdrop this retry layer；
          If an interval is set, it replaces exponential backoff with a fixed interval. The circuit-breaker and re-run-intent logic are process-level, adjustable only on the global settings page.
        </p>
      </div>
      {(["connect", "empty", "stream"] as const).map((k) => (
        <div key={k} className="border-t pt-3 first:border-t-0 first:pt-0">
          <RetryRuleFields
            compact
            layer={k}
            idPrefix="pf"
            value={value[k]}
            onChange={(r) => onChange({ ...value, [k]: r })}
          />
        </div>
      ))}
    </div>
  );
}

/** 'Retry & Backoff'tab: 五层 全局Default Value. */
export function RetryPolicyPanel() {
  const [policy, setPolicy] = React.useState<LLMRetryPolicy>(ZERO_POLICY);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const p = await api.llmRetryPolicy();
      setPolicy({ ...ZERO_POLICY, ...p });
    } catch (e) {
      toast.error(`Read retry strategy failed: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (saving) return;
    setSaving(true);
    try {
      // after端will越界值夹回区间并回传, 直接用回传值Refresh, 所see即所存.
      const saved = await api.saveLLMRetryPolicy(policy);
      setPolicy({ ...ZERO_POLICY, ...saved });
      toast.success("Saved, takes effect immediately (current running round still uses old parameters)");
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const set = (k: LayerKey) => (r: LLMRetryRule) => setPolicy((p) => ({ ...p, [k]: r }));

  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> read the retry policy…
      </div>
    );
  }

  return (
    <div className="grid gap-4">
      <div className="rounded-lg border bg-muted/30 p-3 text-muted-foreground text-xs leading-relaxed">
        A single failed model invocation goes through five retry layers in sequence, from inside out: 
        <span className="text-foreground"> Connect → Empty Response → Same Provider Safe Window → Polling Circuit Breaker → Intent Retry</span>
        .the inner layer is exhausted before moving to the outer layer, so the count is
        <span className="text-foreground">Multiply</span>
         ——maxing out every layer — a single hiccup can burn dozens of requests.
        AllLeave blank to use the active default value; behaves identically to not having this field. The first three layers can be overridden individually per model configuration.
      </div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(Object.keys(RETRY_LAYERS) as LayerKey[]).map((k) => (
          <RetryRuleFields key={k} layer={k} idPrefix="gl" value={policy[k]} onChange={set(k)} />
        ))}
      </div>

      <div className="flex gap-2">
        <Button onClick={save} disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          Save
        </Button>
        <Button variant="outline" onClick={() => setPolicy(ZERO_POLICY)} disabled={saving}>
          AllReset to Default
        </Button>
      </div>
    </div>
  );
}
