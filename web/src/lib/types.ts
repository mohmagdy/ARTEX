// ARTEX domain model — types used across the UI.
// Derived from the functional spec (section 7: About键data形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // OptionalTask name称;空/缺省=not命名,display时回退到Description
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已registerVulnerabilitycount(By Severity分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // Assetcoverage features开About(Create时定,Default开)；false=不计算/不display覆盖度
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设Categories；null/缺省=None
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属CompanyAsset id；空=Unowned
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向'Asset Coverage Map' anode.key 唯一: Asset="a:<id>", Company="c:<id>", 
// NoneAssetline Root Domain="r:<domain>".in_scope=false  是仅用at连线 graycontextnode.
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某AssetatThis TaskExplore图里Aboutlink到 Intent/Actual/Discover (覆盖图node抽屉用).
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// TasksTest scope 一 (coverage denominator + 授权边界).
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // after端 JOIN companies Parse, 仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// Add Enterprise时提交 结构化Asset Scope规则.
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// Asset Scope写In 结果.errors 是本times提交里不合法 line；warnings 是With本times提交NoneAbout, 
// 但会让归属结果不符合预期 既有data问题 (e.g. ip char段存了主机名 Asset).
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// CompanyAsset Scope规则 一 (归属唯一真值Source).
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由after端直接Response
  raw: string; // 原始用户Input, 用at显示和回填
  reason?: string;
}

// Enterprise: type=company  Assetnode + 图标 + Asset计count + Asset Scope规则.
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则before端用Name首char母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // IntentSoft delete(state='deleted')时 Deletion Reason
}

// Dashboard一page:按Create顺序分page node + 这一page涉及 边 + 边additionally一端 node(refs,按 id 索引),
// 这样Every播报都能says清'从哪来, Output了什么',而不用把整张图拉下来.
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // node id → 该node锚定 Asset(DashboardExpand时顺带display,includes本pagenodeWith其邻居).
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// TargetManage卡片用 Target(after端已把 payload 拆成 text/vulnclass).
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  coverage_min_pct?: number;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束Manage卡片用 Operation Constraints(allow=Allow / deny=Ban).
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// Vulnerability处置Status:Pending Process / Processing / Confirmed / Processed / Fixed / False Positive / Ignore / Duplicate / Risk Acceptance / Isolate(黑名单Intercept).
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted"
  | "quarantined";

// FindingAsset 是aVulnerability绑定 Asset(已atafter端预渲染 label).
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表 line id,StatusUpdate 句柄(Tasks内旧node可能缺失)
  vulnclass: string;
  name?: string; // Vulnerability Name;as空时display回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // Detailed Report(Markdown);仅DetailAPIResponse,Listas空
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是DiscoverList Services端分pageResponse.
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // OptionalTask name称;空/缺省=not命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是Discover全表聚合(stats卡 + Vulnerability Type下拉),Services端计算,不受分pageImpact.
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
  // Typedistribution:after端呈现层已按规范桶Collapse(别名合并),Every桶带总count/ConfirmedcountWith
  // 桶内原始写法清单(把桶选项Expand成List筛选 多值件).缺省as空count组——
  // 旧char段不动,vulnclasses 保持原始写法清单(Selected项校验兼容).
  vulnclass_counts?: FindingVulnClassCount[];
}

// FindingVulnClassCount 是Typedistribution里a规范桶 计countline:总count + Confirmedcount;
// values 是该桶覆盖 原始写法(mock/旧档None该char段时回退用桶名单值筛选).
export interface FindingVulnClassCount {
  vulnclass: string;
  count: number;
  confirmed: number;
  values?: string[];
}

// FindingTaskOption 是Discoverpage'按Tasks'筛选下拉 一项:有Vulnerability Tasks(Descriptionas空表示Task deleted,
// before端回退display id)及其Vulnerabilitycount.
export interface FindingTaskOption {
  id: string | number;
  name?: string; // OptionalTask name称;空/缺省=not命名
  description: string;
  count: number;
}

// FindingQuery 是DiscoverList分page/筛选/排序Parameters.
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // Tasks id;"all"/空 = 不按Tasks筛选
  query?: string;
  sort?: "severity" | "time";
  // Asset树node key;Selectedanode = Selected它 整棵子树.空 = 不By Asset筛选.
  assetScope?: string;
}

// ---- Findings by asset (Asset视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是Asset树 anode.key 形e.g. a:<id>(Asset), c:<id>(Enterprise), 
// r:<domain>(库里没有Assetline Root Domain), __none__(No related assets).
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂at该Asset上 Discovercount
  total: number; // includes子孙, 按Discover去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET Withafter端 db.FindingUnassignedAsset 对应.
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一timesUpload File:path 相对该Sessions/TasksWorking directory(即 agent   CWD).
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存Upload时Response;建Tasksbefore把它写进Description)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度, 仅Custom agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // scheduled:Every N Second(0=不scheduled)
  on_finding: boolean; // 任意TasksDiscovery finding triggers when
  on_goal_met: boolean; // 任意Tasks达成Targettriggers when
  on_task_timeout: boolean; // 任意Task Timeouttriggers when
  on_tool_call: boolean; // SelectedTools被Invocation(执lineComplete)triggers when
  on_task_create: boolean; // 任意Tasks被Createtriggers when
  interval_message: string; // 各Trigger件 独立User Message
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call Selected Tools key(至少a)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改Categories 逐Tasks结果.Failed只可能是Task donedeleted, Categories本身 写In是原子 .
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // Agent AutoBound TrafficEvidence, Default Off；不Impact人工绑定
  llm_record: boolean; // LLM Recording开About (DefaultAbout)；Close时不Record任何 LLM Invocation
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 独立Out口Proxy(http/https/socks5), 用at访问搜索Endpoint；WithRecordTraffic  MITM ProxyNoneAbout.空=direct connect.
  web_search_proxy?: string;
  // 全局Out口Proxy(http/https/socks5, can include user:pass), allTarget Traffic走它.EnableTraffic capture时作as
  // MITM Upstream；Stop Capture时直接注In agent   bash/WebFetch.空=direct connect.
  global_proxy?: string;
  python_interpreter?: string; // CustomScriptTools  python interpreter路径(空=运line时检test)
  workers?: number; // 并send工作 agent count(Default3)；Applies to future tasks
  // Tasks并sendMax:同时'Running' TaskscountMax.Close=Unlimited;EnableafterCreate Task超限则排队,有空位Auto启动.
  task_concurrency_enabled?: boolean; // Default false
  task_concurrency_limit?: number; // EnableafterDefault 5
  // LLM Round-robin(Failover).DefaultAbout；Enableafter'Model not specified'  agent atCurrent configuration不可用
  //  (余额不足/key 失效/限流/Servicesanomaly), it auto-switches to the next configuration.
  llm_pool_enabled?: boolean; // Default false
  // 绑定了specifyConfiguration  agent/TasksFailed时是否也回落到Round-robin链.Default false = 绑定即独占.
  llm_pool_bind_fallback?: boolean;
  // Operation Constraints注In范围(Default都开):把Tasks  allow/deny 约束拼进对应 agent  SystemPrompt.
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // experimental feature:noa Model驱动contextCompress(DefaultAbout).Enableafter平台接In 四type agent(planner/
  // worker/主 agent/Chat)由 noa 接管contextCompress,fetch代Built-in compaction;Every run 读一times,对
  // 之after启动  run takes effect.
  noa_compaction?: boolean;
  // ---- Vulnerability IM 推送 (Channel本身是独立资源, see /api/notify/*, 这里only三项Global Configuration)----
  notify_enabled?: boolean; // Push Master Switch, Default开；用at维护期一键止血
  notify_public_base_url?: string; // VulnerabilityDetail回链 外部访问Address；空=message不带回链
  notify_digest_interval_min?: number; // SummaryMode周期 (分钟), Default 30
}

// ---- Vulnerability IM 推送 ----

// NotificationFilter 是Channel 过滤件, char段AllOptional, 缺省即不过滤.
// after端对allchar段都不加校验: Configuration畸形时按'命medium'处理 (宁可多推不可漏推).
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=Unlimited；非空则to求WithVulnerabilityParent Task有交集
  asset_ids?: number[]; // 空=Unlimited；非空则to求WithVulnerability锚定Asset有交集
  vulnclass_include?: string[]; // 空=全收；非空则to求Vulnerability Type命medium任一Keywords (Size写不敏感子串)
  vulnclass_exclude?: string[]; // 命medium任一Keywords即Exclude (Exclude优先at包includes)
  on_status_change?: boolean; // 是否也接收Vulnerability处置StatusChangeevent
}

// NotificationChannel 是aChannel实例.config  char段随 kind 而异, 
// 且凭据char段at读fetch时被替换成 "__masked__" 开头 掩码值——原样回传即表示'不改'.
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由after端按Channel Type给Out, before端据此渲染Password框With'leave blank即不改'Prompt, 
  // 不硬编码任何Channel知识.
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta Response Channel Type元data.
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一Delivery Logs, 用at投递历史WithFailedResend.
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // thinking开About(thinking.type): ""=不send送(Default) | "disabled"=Close | "enabled"=Enable
  thinking_type?: string;
  // thinking强度: ""=不send送(Default) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // Round-robin顺位: 越大越先被Selected.the active configuration is always链首, With本值NoneAbout.
  priority?: number;
  // true = 不作asFailoverTarget (仍可被 agent/Tasks显式绑定Use).
  pool_exclude?: boolean;
  // true (Default)= 流式(SSE) | false = 真·非流式(stream:false, 一times性Response).
  streaming?: boolean;
  // 单times回复 OutputMax(token).0 = doesn't send this field; the server-side default decides.
  // 注意With context_window_k 区分: after者是Model总容量, 只at本地用atCompress阈值.
  max_tokens?: number;
  // Max用哪Requestchar段名, 仅 format="openai" 有意义: 
  // ""=max_tokens (default) |"max_completion_tokens"(OpenAI ReasoningModel只认它)
  max_tokens_field?: string;
  // CustomSessions头名: 非空时EverytimesRequest带该 HTTP 头, 头值=ActiveSessions/Intent  session id.
  // ""=不send送.用at按 session-id 头做PromptBuffer存/sticky-routed network.
  session_header_key?: string;
  // 本Configuration对Retry 覆盖 (建连/空Response/同 provider 安全窗口).leave blank/全 0 = Follow globalPolicy.
  retry?: LLMRetryOverride;
}

// ---- LLM RetryPolicy ----
// 一层Retry 两旋钮.两者都是'0 = Unconfigured': 
//   attempts    0=use defaulttimescount | -1=Close该层Retry | >0=Retry Count
//   interval_ms 0=use default 指count退避 | >0=改用这固定毫Second间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单 LLM Configuration能覆盖 三层 (都是'跟着Endpoint走' Retry).
export interface LLMRetryOverride {
  connect: LLMRetryRule; // Reconnect attempt: 连接重置/Timeout/429/5xx, 流Startbefore
  empty: LLMRetryRule; // Empty response retry: Complete但没有任何内容 (仅 openai Format)
  stream: LLMRetryRule; // Retry with same provider security window: not交付Outputbefore 断流重放
}

// 全局Policy = 上面三层 Default Value + 两层only全局 : 
//   breaker Polling Circuit Breaker (attempts=连续几times瞬时Failed熔断, interval_ms=固定Cooldown时长)
//   intent  Re-run Intent (worker with model_error 收场after整Re-run Intent)
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM Round-robin (Failover)----
// aConfigurationatRound-robin链medium 位置With健康Status.state:
//   ok       Normal
//   degraded 有consecutive failures但not达熔断阈值
//   tripped  Circuit-Breaker, Cooldown期内被Skip (cooldown_secs as剩余Secondcount)
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否asActiveActiveConfiguration (恒as链首)
  excluded: boolean; // pool_exclude: Skip polling
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // Built-inas goals/planner/mainagent/worker；Customas用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定  LLM Configuration；null/absent = 跟随Tasks/Sessions/全局
  max_turns?: number; // 0 = None限制
  run_seconds?: number; // worker 单times运line墙钟Max(Second)；0 = None限制
  web_search?: boolean; // 是否EnableNetwork Search(受System全局开About门控)
  interactive_shell?: boolean; // 是否EnableInteractive式 shell(持久 PTY SessionsTools族)
  // P3 Triggerafter处理Policy(仅Custom agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串line排队 / EverytimesTrigger各自并sendaSessions
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial: 同Tasks合并 / All合并 / Don't merge
  trigger_max_parallel?: number; // 仅 parallel: Every agent 并sendMax；0=Unlimited
  // 绑定count量(仅ListAPIResponse): visible MCP / visible Skill / 绑定Tools
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定  LLM Configuration候选(供'DefaultModel'下拉)；Active绑定see agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // Saved Closing Prompt(空=uses the built-in default)
  wrapup_default?: string; // Built-inDefaultClosing Prompt(占位/Reset to Default)
  wrapup_max_turns?: number; // Saved 收尾roundcount(0=uses the built-in default)
  wrapup_max_turns_default?: number; // Built-inDefault收尾roundcount(供 "0=Default N" Prompt)
  // Tasks级Timeout收尾词(仅 worker/planner, task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // Invocation Statistics (skill_usage 账本).从not被Invocation过  skill: calls=0, last_used 缺省.
  calls: number;
  tasks: number; // Load过它 Taskscount (chat Sessions不计In)
  usage_agents: string[]; // Load过它  agent key
  last_used?: string;
}

// SkillCall 是一times Skill() Invocation (单 skill  Recent CallsList).
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非Tasks场景 (Conversation Session)
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不exists  skill —— "Wanted but none available" 缺口.
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (Built-inTools目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // Custom toolsType
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // Custom tools执line规格(kind!=builtin)
  deferred?: boolean; // schema Latency(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message OrModel determination理由(Model determination带 [Model] before缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: Model Fallback Approval(仅当No interception rules matched时由Model判断) Global Configuration.
export interface JudgeConfig {
  review_edit?: boolean;
  enabled: boolean;
  profile_id: number; // 0 = 跟随Active/DefaultConfiguration
  prompt: string; // 判定Prompt词;GET not设置时after端回填Built-inTemplate全文
  timeout_seconds: number; // ModelInvocationTimeout
  fail_action: "allow" | "ask" | "deny"; // ModelOut错/Timeout/不可Parse时 回退
  ask_timeout_seconds: number; // Model判 ask 转人工after 审批etc.待Timeout
  ask_timeout_action: "allow" | "deny"; // 审批Timeoutafter Default动作
}

// JudgeUsage: Model Fallback Approval(judge 通道) 累计 token Usage + 近 N 天Every日序列.
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── Asset Sync (ScopeSentry data source) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单tools Invocation Statistics (/commands/stats)；errors asamong whichFailed timescount.
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收send  HTTP raw text: Requestas buildBody() sendOut full body (includesTools
  // schema), Responseas原始 SSE 帧.上面  request_body/response_body 是归一化视图, 
  // 丢弃了Tools schema With tool_use 块.旧Recordas空.
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— Current versionWith GitHub 最new正式版 比较结果. */
export interface UpdateCheck {
  /** Active运line Version；开send构建as "dev" Or git describe  带after缀形式. */
  current: string;
  /** 运line形态.docker 下换装只作用at容器可写层, 重建容器会退回镜像Version. */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否exists可回滚 上一Version (artex.old). */
  has_backup: boolean;
  /** 本times启动时自Update自举 结论 (换装Failed / 已回滚etc.), None事send生时as空. */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub Failed时给OutReason, 此时下面 char段都Won't有. */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** Active平台对应 send布包名, with及该 Release 是否真 带了它. */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方Version号是否可比较；开send构建as false, 此时禁用一键Update. */
  comparable?: boolean;
  /** comparable as false 时 Description. */
  reason?: string;
}

/** /api/update/stream 推送 一Update进度. */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅Download阶段有意义 (0-100)；其余阶段as -1. */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}
