// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: Intent / 覆盖 / Tasks / Severity each have a consistent color set.

import type { FindingStatus } from "@/lib/types";

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

export const toneClasses: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  blue: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/20",
  green: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/20",
  amber: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/20",
  red: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/20",
  // rose 用作'Critical'——实心high强调,视觉上明显highat'Critical' 软红描边.
  rose: "bg-rose-600 text-white border-rose-600 dark:bg-rose-600 dark:text-white",
  violet: "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/20",
  slate: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/20",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  blue: "bg-blue-500",
  green: "bg-emerald-500",
  amber: "bg-amber-500",
  red: "bg-red-500",
  rose: "bg-white",
  violet: "bg-violet-500",
  slate: "bg-slate-500",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: "Claimable", tone: "slate" },
  running: { label: "Executing", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Completed", tone: "green" },
  // blocked = Model/API/网络故障Retry用尽, 这Intent基本没真正探成 (非TargetIntercept).
  blocked: { label: "Execution Error", tone: "red" },
  // exhausted = 达到步count/Time预算被medium途掐断, 只写回部分结果 (非方向已探尽).
  exhausted: { label: "Budget Exhausted", tone: "violet" },
  // stopped = 历史软DeleteStatus (保留,历史data).
  stopped: { label: "Stopped", tone: "slate" },
  // deleted = 用户Soft delete了该Intent (保留nodeWith血缘, Deletion Reasonsee delete_reason char段).
  deleted: { label: "Deleted", tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: "Created", tone: "slate" },
  queued: { label: "Queued", tone: "amber" },
  running: { label: "Running", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Completed", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  timeout: { label: "Timeout", tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: "Critical", tone: "rose" },
  high: { label: "Critical", tone: "red" },
  medium: { label: "Medium", tone: "amber" },
  low: { label: "Low Risk", tone: "slate" },
};

// 键Type钉死as FindingStatus: types.ts 加Status而这里漏配色时编译报错.
const finding: Record<FindingStatus, StatusMeta> = {
  pending: { label: "Pending Process", tone: "amber" },
  in_progress: { label: "Processing", tone: "blue" },
  confirmed: { label: "Confirmed", tone: "red" },
  resolved: { label: "Processed", tone: "green" },
  fixed: { label: "Fixed", tone: "green" },
  false_positive: { label: "False Positive", tone: "slate" },
  ignored: { label: "Ignore", tone: "neutral" },
  duplicate: { label: "Duplicate", tone: "neutral" },
  risk_accepted: { label: "Risk Acceptance", tone: "violet" },
  quarantined: { label: "Isolate", tone: "amber" },
};

// VulnerabilityStatus全集 (顺序即筛选/下拉 display顺序), 由 finding map Derived——
// 全 app Total享这一份, 别处不to再Copycount组.
export const FINDING_STATUSES: FindingStatus[] = Object.keys(finding) as FindingStatus[];

const engine: Record<string, StatusMeta> = {
  exploring: { label: "Exploring", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  stalled: { label: "Stalled", tone: "red" },
  idle: { label: "Idle", tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: "In Progress", tone: "blue" },
  met: { label: "Achieved", tone: "green" },
  abandoned: { label: "Abandoned", tone: "slate" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: "Allow", tone: "green" },
  block: { label: "Intercept", tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: "Observe", tone: "slate" },
  confirmed: { label: "Confirm", tone: "green" },
  tombstoned: { label: "Deprecated", tone: "neutral" },
};

// 推送投递Status.sending 用 blue 而不是 amber: 它不是'有问题', 
// 而是'已被领fetch, 正atsend', With pending  etc.待语义to能区分开.
const delivery: Record<string, StatusMeta> = {
  pending: { label: "Pending Send", tone: "amber" },
  sending: { label: "Sending", tone: "blue" },
  sent: { label: "Delivered", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  skipped: { label: "Skipped", tone: "neutral" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  engine,
  goal,
  audit,
  node,
  delivery,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  // finding map 钉了 FindingStatus 键Type (防 types.ts 加Status漏配色), 这里按
  // string 索引fetch值——not知键走 fallback displayraw text.
  const table = maps[domain] as Record<string, StatusMeta>;
  return table[key] ?? { label: key, tone: "neutral" };
}
