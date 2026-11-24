package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本Intent派生自哪些节点（多个事实可共同产生一个Intent）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本Intent产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// continueWork, if set, runs one more turn on a FINISHED intent (engine callback,
	// wired by the planner). It reuses the existing ExecuteWithMessage path, so no
	// parallel scheduler is introduced; nil = continue_intent unavailable.
	continueWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "Human added N targets: …" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "Human added N strategic prompts: …"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetContinueWork wires the engine's original-intent continuation callback.
func (t *ToolSet) SetContinueWork(fn func(intentID int64, msg string) error) { t.continueWork = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "Fact 1 Asset 25 Vulnerability 0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("Facts %d assets %d vulnerabilities %d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + "Task context (exploration graph) required: the current agent is not running within a task, so it cannot retrieve the task's exploration graph; this tool is unavailable. Use it within a task context, or switch to cross-task read tools that include task_id (get_task_node_detail / list_task_findings / get_task_graph, etc.)."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(Explore Link Graph) Explore态势 distillation summary: asset counts, sites without interfaces, frontier, discoveries, hints (human/main agent strategic prompts to include when generating intent). Call this first during planning.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略Prompt；folded in so the
	// planner reads them every round when generating intents (No则只Write不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		if p["kind"] == "route_round" {
			continue // 路线轮次快照是规划预算元数据，不是人类战略Prompt
		}
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	// Coverage counters need every intent, including older nodes outside the
	// frontier/recent-done display windows. Reuse this query without a row cap.
	all, _ := t.ts.ListByKind(db.KindIntent, math.MaxInt)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// done_intents_total：已结束Intent（done/blocked/exhausted）总数，与 recent_done_intents
	// 平Line命名——后者只是它的最新窗口截断视图。两键并排即自描述："Seeing N out of total"，
	// 让 planner 去重时别把"Not displayed"当成"Never dispatched"，无需在Prompt词里另Line解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放Intent真实总数（open_intents 只是其Middle优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 确认Vulnerability总数（Target判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                      // 探索事实/Conclusion数（含No定Conclusion）
	// finding_type_counts：类型分布反馈（spec：Digging direction再平衡 L2 软回路）。本Assign务已产出
	// finding 按折叠后规范桶名计数，与上限值（cap）同段呈现——Planner据此自主发现「某类
	// 5、某类 0」式失衡并向词表优先序里未触顶的方向倾斜（软性观测，不设硬指标）。桶内
	// 计数与 cap 的对比即「还能报几个」；full 标出已触顶的桶。
	// 口径与Same-type limit闸一致：排除 quarantined/false_positive/duplicate/ignored（探索节点
	// state 恒 confirmed，Status真相在 findings 表 → 交叉既有 FindingMetaByNodeID，零新增
	// SQL）。分布只进Planner态势：worker 渲染路径剔除本键（renderWorkerGraphOverview）。
	// 桶计数只折叠一次，finding_type_counts 与 type_coverage 共用同一份结果，保证两处
	// findings 数Word永不漂移。
	typeBuckets := findingTypeBuckets(t, vulnNodes)
	out["finding_type_counts"] = findingTypeCountsFrom(typeBuckets)
	// type_coverage：按Type directory书Write序给出「每类方向的覆盖Status」，让规划按目录补Empty白，
	// 而不是凭感觉发散（spec D5）。每Line：
	//   findings   本Assign务该规范桶的有效 finding 数——与 finding_type_counts 同一折叠桶、
	//              同一Status排除口径（quarantined/false_positive/duplicate/ignored 不计；
	//              无 findings Line的节点按节点态计）。
	//   full       findings >= 目录 cap（该方向Same-type limit已满）。
	//   intents_*  本Assign务 payload 带 vuln_type 的Intent节点按 state 计数：open→open、
	//              running→running、终态（done/blocked/exhausted/stopped）→done；
	//              paused/deleted/Unknown态不计（暂停不可领取、删除等于不存在——宁可少计，
	//              也不让已撤销方向假装排过队）。Intent按目录 fold 归桶；目录外Write法自成
	//              一桶但不进本表（覆盖表只Service「按目录规划」）。
	// 零新增 SQL：finding 与Intent节点都是本函数上方已预取的列表；Intent预取不截断，
	// 明细窗口不Impact覆盖计数。Intent列表取不到时该Line intents_* 全为 0、不报错。与 finding_type_counts
	// 同理仅Planner可见（worker 渲染路径剔除）。
	out["type_coverage"] = typeCoverageRows(srcCatalog(), typeBuckets, all)
	// routes is the planner's compact route ledger: one row per deterministic
	// identity, with attempt count, outcome, tested variants and remaining
	// hypotheses. Raw payloads/events stay in node_detail and worker traces.
	routeStates := t.routeStates()
	routeRows := make([]map[string]any, 0, len(routeStates))
	for _, st := range routeStates {
		routeRows = append(routeRows, routeStateSummary(st))
	}
	sort.Slice(routeRows, func(i, j int) bool {
		if routeRows[i]["stopped"] != routeRows[j]["stopped"] {
			return !routeRows[i]["stopped"].(bool)
		}
		return routeRows[i]["latest_node_id"].(int64) > routeRows[j]["latest_node_id"].(int64)
	})
	out["routes_total"] = len(routeRows)
	if len(routeRows) > 20 {
		routeRows = routeRows[:20]
	}
	out["routes"] = routeRows

	// findings 是Assign务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判Target时一眼看到最Near确认的Vulnerability；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本Vulnerability的Intent。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本Vulnerability由哪个Intent产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此Duplicate。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个Intent产生
		}
		// confidence 带进概览：让Planner一眼看出哪条Conclusion只是 inferred（尤其No定Conclusion
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束Intent里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的AssetTest覆盖度Reference——范围(task_scope)内的Asset里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体Asset由 agent 按需调 list_untested_assets 自Line判断。仅Task context有。
	// Asset覆盖度功能关闭时(coverageDisabled)：只保留 host_count(Target主机数的感知Info)，
	// Drop denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下Text、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if scopes, err := t.as.ListTaskScopeWithSources(t.taskID); err == nil {
				items := make([]map[string]any, 0, len(scopes))
				for _, scope := range scopes {
					item := map[string]any{"kind": scope.Kind, "task_id": scope.TaskID, "source": scope.Source, "reason": scope.Reason, "domain": scope.Domain, "net": scope.Net, "value": scope.Value}
					if scope.CompanyID != nil && t.cs != nil {
						item["company_id"] = *scope.CompanyID
						item["company_name"] = scope.CompanyName
						if rules, err := t.cs.GetScope(*scope.CompanyID); err == nil {
							companyScope := make([]map[string]any, 0, len(rules))
							keywords := []string{}
							for _, rule := range rules {
								companyScope = append(companyScope, map[string]any{"kind": rule.Kind, "value": rule.Raw, "reason": rule.Reason})
								if rule.Kind == "keyword" {
									keywords = append(keywords, rule.Raw)
								}
							}
							item["company_scope"] = companyScope
							item["company_keywords"] = keywords
						}
					}
					items = append(items, item)
				}
				m["scope"] = items
			}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "Coverage asset test coverage (including interfaces and other related assets), a rough estimate for reference only: includes the scope of the current task and directly associated tasks, anchored by facts; associated scopes are read-only. Containerized assets or massive enumeration may lower this value, so do not assume testing is complete based on this; use add_task_scope to supplement this task's scope and list_untested_assets to view untested assets【usually do not call list_untested_assets, just proceed with task progression】;"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "Scope not anchored."
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围Assign务里那是每轮
				// 都Duplicate携带的大量Word符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	return out
}

// findingStatusExcluded reports whether a findings-row status takes the finding
// out of the effective-output 口径 — the per-type cap gate and the planner's
// type distribution share it, so only real, non-redundant output counts.
func findingStatusExcluded(status string) bool {
	switch status {
	case db.FindingQuarantined, db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored, "dismissed":
		return true
	}
	return false
}

// findingStatusMeta 取本Assign务 finding 节点在独立 findings 表的Status真相
// （nodeID → status）。AssetStore 缺席、taskID 未设或查询Failed时返回 nil：
// 调用方回退到节点态（confirmed 计入、dismissed 排除），语义为
// findingTypeCounts / srcClassCapReached 共享。
func (t *ToolSet) findingStatusMeta() map[int64]db.FindingMeta {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	meta, err := t.as.FindingMetaByNodeID(t.taskID)
	if err != nil {
		return nil
	}
	return meta
}

// findingTypeBuckets folds the already-fetched finding nodes into canonical
// buckets: canonical bucket name → effective finding count. Buckets come from
// the hot-loaded hunting-focus fold table (canonical names + alias folding, no
// type vocabulary in code — ADR-0004). Nodes whose standalone findings row is
// quarantined/false_positive/duplicate/ignored are excluded (same effective 口径
// as the per-type cap gate); a node without a findings row for this task uses
// its node-level state (confirmed counts, dismissed does not). Shared by
// finding_type_counts and type_coverage so the two never disagree.
func findingTypeBuckets(t *ToolSet, vulnNodes []*db.Node) map[string]int {
	focus := srcHunting()
	counts := map[string]int{}
	meta := t.findingStatusMeta()
	for _, n := range vulnNodes {
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		vc, _ := fp["vulnclass"].(string)
		if strings.TrimSpace(vc) == "" {
			continue // 无类型的 finding 无法入桶；findings_total 已计它
		}
		status := n.State
		if m, ok := meta[n.ID]; ok {
			status = m.Status
		}
		if findingStatusExcluded(status) {
			continue
		}
		counts[focus.fold(vc)]++
	}
	return counts
}

// findingTypeCountsFrom renders a bucket→count map as the distribution block.
// Rows render in the hunting block's written (priority) order, then remaining
// unknown buckets alphabetically, so the planner reads the same ordering it gets
// in the hunting guidance.
func findingTypeCountsFrom(counts map[string]int) map[string]any {
	focus := srcHunting()
	rows := make([]map[string]any, 0, len(counts))
	seen := make(map[string]bool, len(counts))
	for _, bucket := range focus.Types { // 词表书Write序 = 优先级序 = 稳定渲染槽位
		if counts[bucket] > 0 {
			rows = append(rows, findingTypeCountRow(bucket, counts[bucket], focus.Cap))
			seen[bucket] = true
		}
	}
	rest := make([]string, 0, len(counts))
	for bucket := range counts { // 表未覆盖的新类型自成桶，照常计数
		if !seen[bucket] {
			rest = append(rest, bucket)
		}
	}
	sort.Strings(rest)
	for _, bucket := range rest {
		rows = append(rows, findingTypeCountRow(bucket, counts[bucket], focus.Cap))
	}
	return map[string]any{"cap": focus.Cap, "counts": rows}
}

// findingTypeCountRow renders one bucket; full marks a bucket that has reached
// the per-type cap so the planner sees at a glance which directions are closed.
func findingTypeCountRow(bucket string, count, cap int) map[string]any {
	return map[string]any{"type": bucket, "count": count, "full": count >= cap}
}

// typeCoverageRows renders the type_coverage table: one row per catalog entry,
// in catalog written order (collectable types first, explicitly-not-collected
// ones after — the same ordering the hunting guidance uses), so the planner can
// pick directions by reading down the list and spotting empty rows.
//
// findings reuses the finding_type_counts bucket counts; full marks a bucket at
// the catalog's per-type cap. intents_* count this task's intent nodes that
// carry a vuln_type payload key, folded to canonical names, grouped by node
// state: open → intents_open, running → intents_running, terminal states
// (done/blocked/exhausted/stopped) → intents_done. paused/deleted/unknown states
// are not counted — a paused intent is not claimable and a deleted one should not
// make a direction look already-queued; under-counting is the safe direction for
// a coverage signal. Buckets outside the catalog (new spellings) are folded but
// deliberately omitted from the table: type_coverage only serves "plan by the
// catalog". A nil intent list degrades to all-zero intent columns, never an error
// (zero extra SQL — callers pass lists they already fetched).
func typeCoverageRows(catalog srcTypeCatalog, findingCounts map[string]int, intents []*db.Node) []map[string]any {
	intentsOpen := map[string]int{}
	intentsRunning := map[string]int{}
	intentsDone := map[string]int{}
	for _, n := range intents {
		var p map[string]any
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue // 坏 payload 不计，不Impact覆盖表OthersLine
		}
		vt, _ := p["vuln_type"].(string)
		if strings.TrimSpace(vt) == "" {
			continue // 无类型的Intent无法归入目录方向
		}
		bucket := catalog.fold(vt)
		switch n.State {
		case "open":
			intentsOpen[bucket]++
		case "running":
			intentsRunning[bucket]++
		case "done", "blocked", "exhausted", "stopped":
			intentsDone[bucket]++
		}
	}
	rows := make([]map[string]any, 0, len(catalog.Entries))
	for _, e := range catalog.Entries { // 目录书Write序 = 优先级序
		findings := findingCounts[e.Name]
		rows = append(rows, map[string]any{
			"type":            e.Name,
			"collect":         e.Collect,
			"findings":        findings,
			"full":            findings >= catalog.Cap,
			"intents_open":    intentsOpen[e.Name],
			"intents_running": intentsRunning[e.Name],
			"intents_done":    intentsDone[e.Name],
		})
	}
	return rows
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			if payload["kind"] == "route_round" {
				continue // 预算元数据，不作为继承Prompt展示
			}
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List confirmed vulnerabilities for this task and directly linked tasks (compact: id+task_id+intent_id+vuln_class+severity+summary+status). Linked entries have source_task_id/inherited=true and are read-only. This includes only vulnerabilities; use list_facts for general exploration facts and node_detail(id) for details.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "Synthesize, do not list: Chain causality along relations (which fact spawned which intent, which intent produced which conclusion) into '",
		obj(map[string]any{
			"limit":  intp("Return count, default 20, max 100"),
			"before": intp("Pagination cursor: returns only facts with id less than this value (older); omit or 0 for the latest page"),
			"q":      str("Filter by fact summary keywords (case-insensitive); omit to skip filtering"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "Fetch full exploration graph nodes by id for this task or directly linked tasks. Inherited nodes have source_task_id/inherited=true and are read-only. Only use exploration node ids returned by list_facts/list_findings/graph_overview; use list_assets/asset_neighbors for assets.",
		obj(map[string]any{"id": idp("Explore graph node id (not asset id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("ID required."), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("Exploration node %d not found. If you meant an asset, use list_assets / asset_neighbors (assets and exploration nodes are different id spaces; asset ids cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
// VulnType 是TargetVulnerability Type（目录规范名或别名，Empty = 纯侦察Intent）；Proof 是本方向
// 的最小Verify物（可选，Empty则取目录里该类型的 proof）。批量元素与单条同规则。
type intentItem struct {
	Summary        string            `json:"summary"`
	VulnType       string            `json:"vuln_type"`
	Proof          string            `json:"proof"`
	AssetIDs       []json.RawMessage `json:"asset_ids"`
	ParentIDs      []json.RawMessage `json:"parent_ids"`
	Priority       *int              `json:"priority"`
	PriorityReason string            `json:"priority_reason,omitempty"`
	Route          *Route            `json:"route,omitempty"`
	RouteCap       int               `json:"route_cap,omitempty"`
}

// collectableNames 列出目录内 collect: true 的规范名，保持目录书Write序。
// 规划期拒建Text案里的「当前可收类型」全部从这里现读，Go 侧零类型词表常量
// （ADR-0004：Type directory只住在热载标准Text件的 ~~~types 块里）。
func collectableNames(c srcTypeCatalog) []string {
	names := make([]string, 0, len(c.Entries))
	for _, e := range c.Entries {
		if e.Collect {
			names = append(names, e.Name)
		}
	}
	return names
}

// addOneIntent Create一条Intent节点并连上游血缘，返回 id。
// 约束：Intent只能锚在Confirmed知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在OtherIntent/Target/Prompt上）。顶层全新方向留Empty parent_ids，兜底连 origin fact。
// 这样"Each intent must link to a fact node and be discovery-driven, not speculative planning"从Create路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	unlock := t.ts.LockRouteAdmission()
	defer unlock()
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("Summary cannot be empty")
	}
	// 先校验锚点（建节点前，避免坏锚点留下OrphanIntent）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d not found in this task or directly associated tasks: parent_ids must be existing [fact/finding] node ids; leave parent_ids empty for brand-new top-level directions.", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is %q node; cannot anchor intent: intents must anchor on confirmed facts/findings only, not on intent/target/prompt nodes; leave parent_ids empty for brand-new top-level directions", pidv, n.Kind)
		}
	}
	// 规划期目录校验（票 02，spec D3/D4）：类型非Empty时必须能在热载目录里
	// resolve 且 collect:true；明确No charge与目录外自造类型在建节点前拒建。
	// Empty类型 = 纯侦察Intent，Allow且 payload 不Write类型键。校验通过后落目录规范名
	// （别名Write法折叠，不存别名原Text）与Verify物（调用方给的优先，缺省取目录值）。
	payload := map[string]any{"summary": it.Summary}
	if vulnType := strings.TrimSpace(it.VulnType); vulnType != "" {
		catalog := srcCatalog()
		entry, ok := catalog.lookup(vulnType)
		if !ok {
			return 0, fmt.Errorf("Intent type '%s' is not in the standard types directory: during planning only select collect: yes types from the directory. Current collectable types (in directory order): %s. New types must first be recorded via record_fact, then have maintainers hot-edit standards/src-acceptance.md's ~~~types directory before use; for pure reconnaissance omit vuln_type.", vulnType, strings.Join(collectableNames(catalog), "、"))
		}
		if !entry.Collect {
			stop := entry.Stop
			if stop == "" {
				stop = "This type is explicitly excluded from scope"
			}
			return 0, fmt.Errorf("Intent type '%s' has explicit SRC pricing rules that do not include: %s. Do not create an intent for it—use record_fact to log this observation instead, or choose another direction from currently billable types: %s.", entry.Name, stop, strings.Join(collectableNames(catalog), "、"))
		}
		payload["vuln_type"] = entry.Name
		payload["proof"] = entry.Proof
		if proof := strings.TrimSpace(it.Proof); proof != "" {
			payload["proof"] = proof
		}
	}
	priority, err := t.routePriority(it)
	if err != nil {
		return 0, err
	}
	if reason := strings.TrimSpace(it.PriorityReason); reason != "" {
		payload["priority_reason"] = reason
	}
	anchors := pidList(it.AssetIDs)
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if it.Route != nil {
		states := t.routeStates()
		route := normalizedRoute(it.Route)
		state := states[routeIdentity(route.Entry, route.Family, route.Component, route.Parameter)]
		if err := t.routeContinuation(state, it); err != nil {
			return 0, err
		}
		payload["route"] = route
		if payload["route_consumed"] == nil && len(parents) > 0 {
			payload["route_consumed"] = parents
		}
	}
	if it.RouteCap > 0 {
		payload["route_cap"] = it.RouteCap
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "Generate [Exploration Direction] into frontier and link it into the exploration chain. The intent must select a target type vuln_type from the SRC type directory (~~~types section in standards/src-acceptance.md) and declare the proof artifact proof this direction will obtain; both type and proof are persisted with the intent, and workers execute and report vulnerability types anchored by it. Types marked collect: no in the directory or self-created types outside the directory will be rejected during planning; pure reconnaissance directions may omit vuln_type."+
		"★ Batch priority: Submit multiple new directions found in one round into the intents array at once (saves round-trips vs. per-item calls). Returns an ids array matching intents in length and order (failed items get id=0, details in errors). For single items, omit intents and provide the top-level summary directly.",
		obj(map[string]any{
			"intents":         map[string]any{"type": "array", "description": "[Priority: use this] Array of new exploration directions to process in order. Each element shares the same fields as the top-level fields (summary/vuln_type/proof/asset_ids", "items": map[string]any{"type": "object"}},
			"summary":         str("[Single line] Describe this exploration direction in one sentence: what + why. Declare the type structurally using vuln_type, not just in the summary."),
			"vuln_type":       str("Target vulnerability type for this direction: use standard names or aliases from the SRC types directory where collect: yes (directory = standards/src-acceptance.md's ~~~types section; tool errors list current collectable types). Standard types explicitly excluded (collect: no) and ad-hoc types outside the directory will be rejected. Leave empty for pure reconnaissance/information gathering = no type."),
			"proof":           str("Minimal proof artifact for this type (optional): What counts as proof for this direction. Defaults to the proof copy in the directory for that type; can be overridden by a more direction-specific artifact. Only applies when this direction carries a vuln_type."),
			"asset_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "The [target asset ids] to test/attack in this direction (**pass as many as possible**; 0/1/multiple; these are asset ids returned by list_assets, not exploration node ids): This exploration direction targets which assets (sites/interfaces/parameters/host, etc.). If the direction revolves around specific assets, always pass them—it is the structured tag for 'which targets this exploration hits,' used for deduplication and linking intent to the asset chain. Leave empty only for pure global reconnaissance with no concrete target assets."},
			"parent_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Upstream anchor ids (optional, 0/1/multiple): The facts/findings that collectively produced this direction. **Only fill existing fact/finding node ids, never intent/target/prompts**—intent must anchor on confirmed knowledge, driven by findings rather than empty planning. Pass multiple ids if several facts jointly produce a new intent; leave empty for top-level fresh reconnaissance (automatically attaches to the task origin fact)."},
			"priority":        intp("Priority 0-10; no route defaults to 5, concrete route with evidence anchors defaults to 8, speculative route defaults to 3. Coverage route default must include priority_reason."),
			"priority_reason": str("Concrete rationale for adjusting route default priority; do not use type overrides to bypass stop or budget limits"),
			"route":           routeSchema(),
			"route_cap":       intp("Optional: override route default 6 execution intent cap; set only with clear operational justification, persists after setting"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/vuln_type/proof/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			// route 只描述单条路线：批量时每条Intent各带自己的 route，顶层 route
			// 语义不明（套用到所有条目Will张冠李戴），明确Reject。
			if batch && a.intentItem.Route != nil {
				return actool.Errorf("Batch mode cannot include a top-level route: put each intent's route inside the route field of its element in the intents array"), nil
			}
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投Intent → 若Assign务已 done（无 open Target的 goalless 分支），把它
			// 拉回 running，worker 才能领这条Intent执Line。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不Impact其正常产Intent。Intent节点已在上面建好(open)，复活时不Will被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List this task's target nodes and their states (open/met) to determine if goals are met.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "When you judge a finding/fact proves a goal, call this: link evidence node to goal node and mark goal met.",
		obj(map[string]any{
			"goal_id":     idp("Target node id"),
			"evidence_id": idp("Prove its discovery/fact node id"),
			"reason":      str("Why this evidence satisfies the target"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (task goals are read-only)"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/vuln node of this task or a directly associated task"), nil
			}
			if err := t.verifyGoal(goalNode, evidenceNode); err != nil {
				return actool.Errorf("prove_goal rejected by verifier: " + err.Error()), nil
			}
			if err := t.ts.ProveGoal(goalNode, evidenceNode, a.Reason); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 每标记一个Target met，就检查本Assign务是No【所有Target】都已 met；若是，自动判定
			// Assign务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if met, err := t.allGoalsVerified(); err == nil && met {
				goals, _ := t.ts.ListByKind(db.KindGoal, 1000)
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("All %d targets met (last triggered by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; all task goals achieved; task auto-completed", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "[End Entire Task Immediately] Call only after all targets pass prove_goal evidence verification. It cannot bypass per-target proof and is not for ending the current planning round; end the round directly when no new intent or worker wait exists.",
		obj(map[string]any{"reason": str("Rationale for meeting goal")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if t.ts == nil {
				return actool.Errorf("goal_met requires task context"), nil
			}
			met, err := t.allGoalsVerified()
			if err != nil || !met {
				return actool.Errorf("goal_met rejected: prove every goal with evidence first"), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "Record confirmed vulnerabilities, using evidence to provide verifiable artifacts like command outputs and logs. Fill description / impact / remediation in delivery-report style: directly describe functionality and root cause, verified impact, and actionable fixes; avoid tool names, search processes, or procedural notes like 'traffic not bound'. Pass the current intent_id in task context. The returned finding_id is an independent vulnerability record ID, while finding_node_id is the exploration node ID (keep this node number on the first line).", obj(map[string]any{
		"vulnclass": str("Optional: vulnerability category; if omitted, defaults to current intent's vuln_type; must match intent type"), "name": str("Vulnerability name"), "severity": str("critical|high|medium|low"), "summary": str("Discovery summary (work log, not report body)"),
		"intent_id": idp("Current task's intent id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Affected asset id"},
		"evidence":         str("Evidence/PoC text: Curated key fragments proving the vulnerability (≤20 lines). Complete request/response payloads should be bound to traffic records via traffic_refs, not dumped in full within evidence."),
		"description":      str("Vulnerability description (delivery format): how the feature works, root cause, what an attacker can do; state only verified facts, no process narration; ≤200 characters total."),
		"impact":           str("Vulnerability Impact (Delivery Format): Verified data/permission impact, quantified per line"),
		"remediation":      str("Remediation suggestions (delivery style): executable parameter-level fixes, itemized"),
		"session":          str("Optional: test accounts and session context. Credential relevance rule: write account and credential details (role, account identifier, verification Cookie/token, account source, isolation method) only when reproduction depends on login state or a specific account; if the vulnerability can be reproduced without login and is credential-agnostic, omit the entire section and do not include unrelated account/password info."),
		"evidence_hint_id": idp("Optional: the prompt node ID corresponding to this vulnerability in this task, automatically carrying its structured traffic_refs; cannot reference inherited prompts or prompts from other vulnerabilities"),
		"traffic_refs": map[string]any{"type": "array", "description": "Optional; for HTTP/HTTPS vulnerabilities, first search and verify each request/response indeed supports the vulnerability conclusion, then fill real IDs in reproduction order. For non-HTTP vulnerabilities like TCP, uncollected data, or no exact match, omit or pass [], not blocking reporting; explain reasons in evidence and provide other verifiable artifacts. Do not guess IDs, infer association by domain/time, or repeat probes solely to patch missing packets. Use for baseline normal comparison / proof vulnerability proof / verification supplementary validation / supporting auxiliary evidence.",
			"items": obj(map[string]any{"traffic_id": str("Real traffic IDs returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("How this traffic supports the vulnerability conclusion")}, "traffic_id")},
	}, "severity", "summary", "description", "impact", "remediation"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			Description, Impact, Remediation, Session    string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding requires task context; for platform conversations, hand over vulnerabilities via add_task_hint to the corresponding task, including existing traffic_refs in the hint for the task Agent to register. Registered vulnerabilities can be re-bound using bind_finding_traffic."), nil
		}
		if strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Impact) == "" || strings.TrimSpace(a.Remediation) == "" {
			return actool.Errorf("description / impact / remediation are required: the report directly uses these three fields; complete them in delivery style and retry; session is optional."), nil
		}
		if !db.ValidSeverity(a.Severity) {
			return actool.Errorf("Severity must be one of critical / high / medium / low (choose per SRC grading discipline: downgrade if uncertain, never upgrade)."), nil
		}
		// 类型归属校验（票 01，取代旧版 SRC 黑名单硬闸）：目录（~~~types）是
		// 类型归属唯一机器来源。规则①Intent锚定：worker 当前Intent（ownerNode，
		// Intent节点）的类型是硬锚——省略 intent_id 时沿用其类型，显式填Write须与它
		// 同桶，改指其他Intent也不能绕过；无当前Intent时按传入 intent_id 兜底。
		// 规则②范围规则：collect:false 明确拒收并Cite其 stop Text案；规则③目录外
		// Unknown类型Allow（词表不堵死新类型）。校验通过后落库统一用规范名。
		catalog := srcCatalog()
		vulnClass := a.VulnClass
		intentType, intentProof := "", ""
		resolveIntentType := func(id int64) {
			if intentType != "" {
				return
			}
			if node, err := t.ts.GetNodeWithSources(id); err == nil && node != nil && node.Kind == db.KindIntent {
				var ip map[string]any
				if json.Unmarshal(node.Payload, &ip) == nil {
					if v, _ := ip["vuln_type"].(string); v != "" {
						intentType = v
						intentProof, _ = ip["proof"].(string)
					}
				}
			}
		}
		if t.ownerNode > 0 {
			resolveIntentType(t.ownerNode)
		}
		if intentType == "" {
			if iid := pid(a.IntentID); iid > 0 {
				resolveIntentType(iid)
			}
		}
		if intentType != "" {
			if vulnClass == "" {
				vulnClass = intentType
			} else if catalog.fold(vulnClass) != catalog.fold(intentType) {
				if intentProof == "" {
					if e, ok := catalog.lookup(intentType); ok {
						intentProof = e.Proof
					}
				}
				return actool.Errorf(fmt.Sprintf("Type mismatch: current intent type is '%s' (what we're calculating with: '%s'), reported vulnclass is '%s'. Strengthen existing finding (no duplicate reports for same root cause) or record_fact the observation; do not change reported type.", intentType, intentProof, a.VulnClass)), nil
			}
		}
		if entry, ok := catalog.lookup(vulnClass); ok && !entry.Collect {
			return actool.Errorf(fmt.Sprintf("Vulnerability type '%s' is outside SRC collection scope: %s. Use record_fact to log observations, or report collect: yes types within directory.", entry.Name, entry.Stop)), nil
		}
		if entry, ok := catalog.lookup(vulnClass); ok {
			vulnClass = entry.Name
		}
		// Same-type limit闸：单Assign务内单一Vulnerability Type的有效产出（pending+confirmed）触顶即
		// 拒收并引导转向；上限值与折叠词表均在热载标准Text件维护（见 finding_cap.go
		// 与 srchunting.go），代码不含类型词表常量（ADR-0004）。归属校验通过的类型
		// 才参与计数，两个闸互不干扰。
		if n, limit, reached := t.srcClassCapReached(vulnClass); reached {
			return actool.Errorf(fmt.Sprintf("Category limit reached: this task's effective output for type (%s) has reached %d/%d, no new findings accepted. Please strengthen existing findings (append evidence and impact scope, do not create new reports for the same root cause) or use record_fact to log this observation and pivot exploration to other non-limited types.", vulnClass, n, limit)), nil
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: vulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs),
			Description: a.Description, Impact: a.Impact, Remediation: a.Remediation, Session: a.Session}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "Closed; can be manually linked on page" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id must be a valid hint node ID; omit if no handoff hint exists"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("Traffic evidence storage unavailable; no vulnerabilities registered"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "Vulnerability saved, traffic not bound. TCP/no-packet cases can proceed normally; if verified HTTP traffic exists, use available bind_finding_traffic or the vulnerability page to bind it, then complete evidence handover. Do not duplicate create vulnerabilities."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "Vulnerability saved. Agent auto-traffic binding is off; you can manually associate traffic on the page."
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一Line关键Evidence（命令+关键输出Line），SupportConclusion、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
	Route      *Route            `json:"route,omitempty"` // 技术利用路线（可选）
	Outcome    string            `json:"outcome,omitempty"`
}

// recordOneFact Write一条 fact 节点并连到Intent（intent→yields→fact）。defaultIntent 为
// 批量时的默认Intent（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("Summary cannot be empty")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	if it.Route != nil {
		payload["route"] = normalizedRoute(it.Route)
	}
	if o := strings.TrimSpace(it.Outcome); o != "" {
		payload["outcome"] = o
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id must be an intent of this task (task intents are read-only)")
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "Write exploration [facts/conclusions] into the exploration graph, linking to the generating intent (intent_id). Records exploration results—including fingerprints/enumeration [positive conclusions], and 'port closed'/'parameter not injectable'/'no login entry found' [negative conclusions]."+
		"⚠️ Multiple observations from a single exploration must be [summarized into one fact], not split into multiple; merge whenever possible: summary=one-sentence summary of the conclusion, detail=relevant details (may include multiple specific items). Example: fingerprint intent → one fact {summary"+
		"★facts array writes multiple [distinct] conclusions in one call (each may omit intent_id, defaulting to the top-level intent_id). Returns an ids array, same length and order as facts.\n"+
		"⚠️ Write only conclusions you [actually saw] in the tool output, no hallucination. Use evidence and confidence to prevent inaccurate conclusions from polluting the graph:\n"+
		"· evidence=One-line key evidence supporting this conclusion (command + most proof-relevant output), **keep it concise**—details are in detail; do not paste large output blocks here.\n"+
		"confidence=observed (directly seen in output) | inferred (deduced from observed behavior)."+
		"Negative conclusions (e.g., not injectable, port closed, no entry found) should state only 'observation + tentative reading' — report what you actually saw and let the planner decide whether to abandon the direction based on the big picture. Always include evidence; mark as 'inferred' if the method wasn't exhausted or evidence is weak (including single probes that look like a hit), and mark as 'observed",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "[Use when multiple different conclusions exist] Array of facts; each element shares the same top-level fields (summary/detail/evidence/confidence/intent_id/asset_ids/route/outcome); omit intent_id to inherit the top-level intent_id. Return ids matching this array's length and order.", "items": map[string]any{"type": "object"}},
			"summary":    str("A single summary sentence of the exploration conclusion (a generalization of detail)"),
			"intent_id":  idp("The intent id that generated this fact (your assigned intent; default for all items in batch)"),
			"detail":     str("Relevant facts for this session: include multiple observed facts here"),
			"evidence":   str("One line: key evidence — command + the 1–2 output lines that best prove the conclusion. Keep it concise; avoid pasting large blocks (details go in detail)."),
			"confidence": str("observed (directly seen in output) | inferred (deduced from phenomena). Always label negations accurately."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Related asset IDs (optional, 0/1/multiple): which assets this fact involves"},
			"route":      routeSchema(),
			"outcome":    map[string]any{"type": "string", "description": "This step's route result (optional): progress=advancement made; negative=valid negative; blocked=technically hindered; no_interaction=healthy window with no interaction yet; service_unavailable=OOB service unavailable; observation_incomplete=observation window unfinished, cannot determine; insufficient_impact=interaction exists but impact insufficient for report; prerequisite_disproved=precondition falsified; variants_exhausted=key variants exhausted; impact=impact confirmed. Do not fold all failures into negative."},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定Asset,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent auto-binding of traffic is disabled; hints carrying traffic_refs were not saved. Enable it in system settings, or transfer only text.")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("Text field cannot be empty")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批Write完后统一触发一次（带上PromptText本），
	// 避免一次 add_hint 多条Prompt逐条刷屏 planner 的触发Line。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text           string   `json:"text"`
	VulnClass      string   `json:"vulnclass"`
	CoverageMinPct *float64 `json:"coverage_min_pct,omitempty"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到Assign务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器Write的记 "goals"、主 agent 运Line时记
// "human"。唤醒 planner 由 setGoals 在整批Write完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("Text field cannot be empty")
	}
	payload := map[string]any{"text": text}
	if it.CoverageMinPct != nil {
		if *it.CoverageMinPct < 0 || *it.CoverageMinPct > 100 {
			return 0, fmt.Errorf("coverage_min_pct must be between 0 and 100")
		}
		payload["coverage_min_pct"] = *it.CoverageMinPct
	}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本Assign务】新增探索Target(goal 节点)。既是Target拆解器的提交工具,也是主
// agent 运Line时补Target的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"Add an exploration goal(goal) for [this task]. Goal = final deliverable/verifiable result, not an attack step or reconnaissance action.\n"+
			"★Priority batch: pass multiple targets in the goals array for a single submission, returning ids of equal length and order (failed items get id=0, details in errors). For a single target, omit goals and provide the top-level text directly.\n"+
			"vulnclass optional: corresponding vulnerability class (e.g. SQLi/IDOR); leave blank for business logic targets. Target achievement marked by system as met; this tool only adds.",
		obj(map[string]any{
			"goals":            map[string]any{"type": "array", "description": "[Priority: Use this] Array of new targets to process in order. Each element: text (required, one independently verifiable final target) + vulnclass (optional). Return ids matching this array's length and order.", "items": map[string]any{"type": "object"}},
			"text":             str("[Single] One independent verifiable final goal"),
			"coverage_min_pct": map[string]any{"type": "number", "minimum": 0, "maximum": 100, "description": "Optional: fill 0–100 only when user explicitly requests asset coverage percentage; each item in batch goals also supports this field."},
			"vulnclass":        str("[single] Map to a specific vuln_type if known (e.g., SQLi/IDOR); leave business logic goals blank."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals disabled: ExplorationStore not initialized"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个Target:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运Line时新增Target → 把已完成/暂停的Assign务拉回 running 继Continue(终态门Will
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器Write "goals"、主 agent Write "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("Text field cannot be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本Assign务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是Target
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运Line时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束Will被Injection planner/worker 的系统Prompt以约束探索边Boundary。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"Add operational constraints to [this task] to bound exploration scope: type=allow (permitted actions) or deny (forbidden"+
			"Constraints are rules about 'what can/cannot be done' (e.g., 'only test current ports, not others', 'no write operations on production DB', 'passive reconnaissance only'), not goals or attack steps."+
			"★Batch priority: submit multiple constraints in one array, returns ids array of equal length and order (failed items id=0, details in errors). For single items, omit constraints and provide text/type at the top level."+
			"Register only constraints explicitly stated in task goal/description; do not invent; default to deny if uncertain type (more conservative).",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "[Priority: Use this] Array of new constraints to process in order. Each element: text (required, one constraint) + type (allow|deny). Return ids matching this array's length and order.", "items": map[string]any{"type": "object"}},
			"text":        str("[Single] Content of one operation constraint"),
			"type":        str("[single] allow or deny; defaults to deny if unspecified."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints disabled: ExplorationStore not initialized"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "Attach human/main agent strategic prompt to exploration graph; planner reads it on next intent generation.\n"+
		"★ Batch first: submit multiple hints in a hints array in one call (saves round trips vs. individual calls). Returns an ids array matching hints in length and order (failed items have id=0, details in errors). For a",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Priority] Build the new hints array sequentially. Each element shares the top-level fields (text/asset_ids/traffic_refs). Return an ids array matching the length and order of this array.", "items": obj(map[string]any{"text": str("Prompt"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[Single] prompt content, e.g., 'focus on auth post-exploitation APIs'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Anchored asset id (optional, 0/1/multiple)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略Prompt：…」触发，让 planner 明确"This turn triggered by new hint"并看到Prompt；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自Line读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "Terminate a running intent (work). Use this to stop off-track or meaningless exploration; terminated intents are marked stopped and won't auto-reclaim. Check what it's doing with get_worker_output first before deciding.",
		obj(map[string]any{"intent_id": idp("Intent ID to terminate (= work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (task intents are read-only)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("Termination signal sent to work for intent %d", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("Stop doing X, focus on Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "Inject a real-time correction instruction into a running intent (work) without interrupting it or losing progress: the worker will receive your instruction before the next action and adjust accordingly. Use this for [intent-level] corrections like 'stop pursuing X, focus on Y'; if the overall direction is wrong, use kill_work and dispatch a new intent instead. Recommended to first check what it's doing with get_worker_output.",
		obj(map[string]any{
			"intent_id": idp("Intent ID to correct (= work handle)"),
			"message":   str("Correction directive for the worker: explicitly tell it what to stop and what to pivot to"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (task intents are read-only)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("Correction directive injected into work for intent %d (takes effect on next step)", id)), nil
		})
}

// continueIntent continues a finished intent in place with new technical
// information. It reuses the engine's ExecuteWithMessage path (no parallel
// scheduler) and charges the run to the same route budget.
func (t *ToolSet) continueIntent() actool.CoreTool {
	return t.writeExpTool("continue_intent", "Execute another round on the original intent's same session, continuing the same path with new technical information (do not create a new intent, do not reset deduplication or budget). Applicable when the original intent completed normally but new facts/findings or untested key variants exist; path budget accumulates by run count and is rejected upon reaching the limit or when the path stops.",
		obj(map[string]any{
			"intent_id":  idp("Original intent id to resume"),
			"message":    str("New technical information and next steps for the original worker (explicit new facts/variants, not just rewording)"),
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "New fact/finding id(s) for this rerun (at least one substantive evidence not previously used on this route)"},
			"route":      routeSchema(),
			"route_cap":  intp("Optional: set a persistent budget for this route; defaults or existing limits apply if omitted"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			unlock := t.ts.LockRouteAdmission()
			defer unlock()
			if t.continueWork == nil {
				return actool.Errorf("continue_intent currently unavailable"), nil
			}
			var a struct {
				IntentID  json.RawMessage   `json:"intent_id"`
				Message   string            `json:"message"`
				ParentIDs []json.RawMessage `json:"parent_ids"`
				Route     *Route            `json:"route"`
				RouteCap  int               `json:"route_cap"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required: describe new technical details and next step"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must belong to this task's intent"), nil
			}
			if node.State != "done" && node.State != "blocked" && node.State != "exhausted" && node.State != "stopped" {
				return actool.Errorf(fmt.Sprintf("Only resume completed intents (done/blocked/exhausted/stopped); current state is %s. Use steer_work for running ones; unstarted ones will be auto-picked up by the worker.", node.State)), nil
			}
			var payload map[string]any
			if json.Unmarshal(node.Payload, &payload) != nil {
				return actool.Errorf("Intent payload cannot be parsed"), nil
			}
			original := routeFromPayload(payload)
			route := a.Route
			if route == nil {
				route = routeFromPayload(payload)
			}
			if route == nil {
				return actool.Errorf("This intent lacks route info: pass route(entry/technique family/component/"), nil
			}
			if original == nil || routeIdentity(original.Entry, original.Family, original.Component, original.Parameter) != routeIdentity(route.Entry, route.Family, route.Component, route.Parameter) {
				return actool.Errorf("Continuation runs must not alter the original intent's route identity; use add_intent for new entry points or mechanisms"), nil
			}
			parents := pidList(a.ParentIDs)
			if len(parents) == 0 {
				return actool.Errorf("parent_ids required: rerun must cite substantive fact/finding not previously used on this route"), nil
			}
			states := t.routeStates()
			state := states[routeIdentity(route.Entry, route.Family, route.Component, route.Parameter)]
			if err := t.checkRouteContinuation(state, route, parents, a.RouteCap); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			consumed := appendUniqueInts(payloadRouteConsumed(payload), parents...)
			runs := payloadRouteRuns(payload)
			if runs < 1 {
				runs = 1
			}
			runs++
			prepared, err := t.ts.PrepareIntentContinuation(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !prepared {
				return actool.Errorf(fmt.Sprintf("Intent %d state changed, not resuming", id)), nil
			}
			routePayload := map[string]any{}
			if raw, err := json.Marshal(normalizedRoute(route)); err == nil {
				_ = json.Unmarshal(raw, &routePayload)
			}
			if err := t.ts.UpdateIntentContinuation(id, routePayload, consumed, a.RouteCap, runs); err != nil {
				_ = t.ts.RestoreIntentContinuation(node)
				return actool.Errorf(err.Error()), nil
			}
			if err := t.continueWork(id, a.Message); err != nil {
				_ = t.ts.RestoreIntentContinuation(node)
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("intent %d resumed (counted against same-route budget)", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至Middle止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "Retrieve the final output conclusion of a specific intent (work) from this task or its directly linked task. Linked task results carry source_task_id/inherited=true and are read-only. Return its summary on normal completion; for stopped/abnormal work, return the last output up to the interruption point.",
		obj(map[string]any{"intent_id": idp("Intent id (= work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id does not belong to this task or its direct child tasks"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(This work has no output yet)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(This work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"Inspect the [execution process] of a specific intent/work (distinct from get_worker_output which only returns final conclusions). Three usage patterns:\n"+
			"① Pass only intent_id → returns a summary stream for each step of that work (summary≤100 chars, includes step_id; just action outlines, no full outputs)."+
			"② intent_id + q → return only the step summary matching keywords (search in both summary and full output; still return only summary, use ③ to view content);\n"+
			"③ intent_id + step_ids → returns full details for those steps; max 5 per call, excess truncated to first 5 with notice in notice/omitted_step_ids."+
			"Typical flow: first ①/② locate the step_id of the suspicious step, then ③ retrieve its full output. Exclude thinking steps. Supports direct association with historical task traces; results carry source_task_id/inherited=true and are read-only.",
		obj(map[string]any{
			"intent_id": idp("Intent id (= work handle)"),
			"q":         str("Keywords: return only summary/complete output steps matching it (optional; mutually exclusive with step_ids)."),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "To fetch full content, provide step_id (from ①/② return; max 5 per call, extra truncated to first 5, rest listed in omitted_step_ids)."},
			"limit":     intp("Summary stream/retrieval return limit (optional)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id does not belong to this task or its direct child tasks"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"At most %d full steps per call, this returns first %d (%v), remaining %d are %v."+
							"If this content sufficiently locates the target, skip remaining steps; if continuation is needed, invoke these step_id(s) again.",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【Generally discouraged as most system info is already provided】Search within this task's other work execution by keyword (q) to recover items a worker observed but never wrote into facts (e.g., a path/token/error)."+
			"Automatically excluded steps belonging to your own intent (those already in your context)"+
			"Return only a summary (≤100 chars) of matched steps, each with intent_id; then use get_worker_trace(intent_id, step_ids=[...]) to fetch full content.",
		obj(map[string]any{
			"q":     str("Keywords (searched across all work step summaries and full outputs)"),
			"limit": intp("Return limit, default 100 (optional)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q required"), nil
			}
			// 排除调用者自身这条Intent的步骤（worker 的自有 trace 已在其上下Text里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"[Generally not recommended, as the system already provides most information] List of [executed work (intents)] in this task: intent_id + one-line direction (summary) + status."+
			"You (worker) cannot see the exploration graph; use it to discover which works merit review — then inspect steps via get_worker_trace(intent_id) and fetch details with get_worker_trace(intent_id, step_ids=[...])."+
			"Lists only executed states (running/done/exhausted/blocked/stopped), excludes open. Note: your task boundary remains the assigned intent; reviewing other work is for observation/reuse only to avoid redundant labor.",
		obj(map[string]any{
			"q":     str("Filter by summary keyword (optional)"),
			"limit": intp("Return limit, default 50 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(), t.continueIntent(),
		// report_finding：规划态势研判时若自身已确证Vulnerability，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看Enterprise列表 + scope + Asset数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全Asset库（配合 list_untested_assets 的"No tests in scope."视角，
		// 补上"Search entire DB by domain/fingerprint/port/status_code etc."的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把Domain/IP/CIDR/ICP/关键词纳入某公司的Asset范围（自动认领命MiddleAsset）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本Assign务Test范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本Assign务No tests in scope.Asset(类型+分页)，自Line决定补测。
		t.listUntestedAssets(),
	}
}
