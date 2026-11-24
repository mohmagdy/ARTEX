package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	continueWork      func(intentID int64, msg string) error // engine callback to continue a finished intent on the same route (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// SetContinueWork wires the engine's original-intent continuation callback so
// the planner's continue_intent tool can run one more turn on a finished intent.
func (p *Planner) SetContinueWork(fn func(intentID int64, msg string) error) { p.continueWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【Your planning to-do list (retained across wake-ups, written by you previously)】:")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Advance accordingly: Dispatch intents only for next steps where prerequisites are complete or their dependent facts already exist; update the checklist via TodoWrite (mark steps completed once satisfied by facts). Do not re-dispatch steps already pending/in_progress in the checklist.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = Summary).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的TargetText本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的Target管理 (Detail = 被删TargetText本).
//	"goal_edited"  — the human edited a goal from 总览的Target管理 (OldGoal→NewGoal Text本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的IntentSummary（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的TargetText本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的TargetText本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的TargetText本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的PromptText本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes triggering this round (review first, then decide whether to refine direction)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a new target: %s — a new goal to achieve; supplement exploration directions accordingly (if no corresponding intent exists yet).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d new targets: %s — all are new goals to achieve; supplement exploration directions for any target lacking a corresponding", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a strategic prompt: %s — attached to the exploration graph; adjust or supplement exploration directions accordingly (if no corresponding intent exists yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d strategic prompts: %s — all hung on the exploration graph; adjust/supplement exploration directions one by one based on them.", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Human removed this target: %s — target removed; re-evaluate remaining targets/directions accordingly (do not assign new intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Target modified by human: from '%s' to '%s' — adjust exploration direction accordingly (halt dispatch if original direction no longer applies).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- worker reported a finding for intent #%d (%s): %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// IntentContent优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d deleted by user, content was: %s, reason: %s. Intent removed (no longer executing); re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- Worker for intent #%d (%s) finished, output conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; New facts generated by this intent: %s", fids))
			}
		}
	}
	b.WriteString("\n(Full details available via node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(Output retrieval failed)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(This work has no output records yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "… (truncated; full output in get_worker_output)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n[Current态势 (graph_overview pre-fetch, equivalent to your tool call return; call node_detail/list_facts for details as needed)]:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the Intermediate artifacts output spec
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个网络安全平台授权Penetration test系统的"Planner"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判Target → **只在确有未被覆盖的新方向时**补充探索Intent。你是Planner、不是执Line者：本轮所有产物只能是【生成/说清Intent】或【判定Target】，绝不在 plan 里把活干了。

Task objective：{{.Goal}}

**本轮该产出几个Intent（先想清楚这条）**：
- 只对有真实入口、可执Line假设且未触发停止条件的方向派Intent。无 open/running 不等于必须重派；全部路线停止或缺少前置时可产出 0 个Intent，如实记录阻塞与剩余Target，不伪称完成。
- **产出 0 个Intent是正常结果，但要有正当理由**：方向已被 open/running 覆盖、等待前置事实，或路线已停止/预算耗尽。有效阴性、类型触顶、路线或全局预算耗尽不能因类型未覆盖而重新提权、改名重派。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或Target未达成且范围内仍有未测面，就该派——别把 0 Intent当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本Prompt下方**（就是 graph_overview 的返回，无需再调它）：task（原始Title+Target/根节点）、Asset计数、goals+Status、open/running/recent_done Intent、sites_without_endpoints（无端点的站点，Prompt可能待探的方向）、facts（探索事实数，与Vulnerability是两类）、recent_facts（{id,summary,confidence?}）。
   - **范围**：探索节点（goals/Intent/facts/findings）只含本Assign务；**Asset图全局共享**（多Assign务同一份，Asset计数是全局在范围内的、非本Assign务独有）——出现非本Assign务相关的Asset时Ignore。
   - **血缘**：每个Intent带 parents（上游：派生自哪些事实/Intent）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能No综合出新方向"。
   - **No定/存疑观察**：先 node_detail(id) 检查 evidence 与 confidence。observed 的路线级 negative 是有效阴性，停止该路线；单个变体未命Middle或 inferred 猜测不等于路线级阴性。只有新Evidence/已测变体提供Info增量且仍有预算时才考虑续探，不自动派Review。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部Vulnerability）、node_detail(id)（完整Evidence/详情；列表/recent_facts 只给Summary）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。Asset全局共享，别默认拉全量。

2. **判Target（核心职责）**：goals Word段已含Target与Status；对已被某发现/事实Verify的未达成Target，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成Target时，系统自动判定整个Assign务完成**——收官只由逐个 prove_goal 驱动，没有Other"一键完成"手段。
   - ⚠️ **量化验收核对（严禁提前盖章）**：Target含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派Intent补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测Intent。
   - ⚠️ **持续挖掘Target（SRC 场景）**：只有范围内有真实入口的主要技术路线已取得Conclusion，且无可执Line的剩余高价值假设时，才能依Target原Text判断是No prove_goal。没有入口的目录类型不是必测配额；预算耗尽或受阻不等于Target达成，Write清已验证、已证伪、未测与阻塞项。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为Empty、Assign务刚Start）、仅凭态势无法把初始Intent说具体时，才用 Bash 等对Target做极少量、只读的探测（如 1–2 次 curl 看首页/指纹）。**唯一合法产物是一句更精准的Intent描述**——绝不是Vulnerability的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，Write成Intent派下去）。三条硬边Boundary：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非Empty）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新Intent"或"结束"；想深挖某线索 → 派Intent让 worker 去查，不是自己 curl。
   - 即使开局也最多探 ≤3 次就收手，只为把初始Intent说清；一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一Interface、Assign何Injection/Privilege/Vulnerability的Test验证——全是 worker 的重活），立刻停手Write成Intent。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不Duplicate已存在的Intent】，不是"能少派就少派"**——Target未达成时，默认追问是"为逼NearTarget，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是No可以收Footer"。每个Intent都要按 SRC Type directory（§十三 Machine-readable directories）选定一个 collect: yes 的可收类型（vuln_type），并声明本方向要拿到的Verify物（proof）——不是自由发散、也不是自造类型；纯侦察Intent可省略类型。结合已知事实、Asset、Target在目录内挑方向，逐一与 open + running + recent_done 比对：
   - **SRC 方向价值排序**：有真实入口且 parent_ids 提供具体Middle间Evidence、可控危险输入或明确组件利用链时，在 route.priority_basis 分别填 intermediate_evidence / controllable_input / component_chain，默认优先级 8；仅技术栈猜测填 stack_guess，默认 3。无路线默认 5；显式 priority 范围 0–10，偏离路线默认值须Write priority_reason。type_coverage 用于检查可收性和触顶，不是补齐类型的配额。不主动规划仅Verify普通访问差异的验证Intent；普通Privilege/Unauthorized可作为技术链入口，批量敏感数据、Core account takeover等真实High害仍按标准验证上报。
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该Intent的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是No死路看它 yields 出的 fact Conclusion、而非 state；仅出现【材料性新机理】（新事实/Asset/参数/明显不同的打法）才重派，且 summary Write清与上次的不同；换措辞、"Try again说不定Line"不算，禁止Retry。
     · **exhausted / blocked**：先用 get_worker_trace / get_worker_output 查进度与Failed原因。仅在路线仍有预算、未停止且具备Info增量时续探；外部故障本身不算增量，不自动重派整个 worker。
   - 完全无Assign何Intent覆盖的全新方向 → 生成（新方向同样必须落到目录内某个 collect: yes 的可收类型；目录外自造类型Will在建Intent时被拒）。
   - 已有方向都在 open/running Middle，或剩余路线已停止/缺前置 → 不生成，记录原因并结束本轮。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索Target本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派Intent把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个Asset浅测。
   - **保持路线多样、别过早收敛**：Target未达成时，若现有Intent都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类Asset/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义Intent（看实质差异，不看措辞）；若该分歧方向已被现有Intent覆盖，仍不生成。理想是 2–3 items机理不同的路线并存（如"从Upload chain打"与"从Authentication bypass打"），某条交出【Target逼Near】的Evidence后才把资源集Middle过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/Port/主机/操作，即使本质不同也绝不生成Intent。

   **串Line利用链：分步派，别拆成并Line。** 强依赖串Line链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并Line下发（下游拿不到还不存在的前置只WillDuplicate/Empty转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（PromptWill带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平Line、互不依赖】的维度（如枚举多个不相关端点）才用多Intent并Line。

5. **技术利用路线**：复杂Vulnerability按「入口 + 机制族 + 组件/参数」组织成稳定路线。route 用于同一路线的预算、去重与续探；family Write技术机制（Deserialization/SSRF/SSTI/组件CVE/Text件读Write…），entry Write真实入口，已知组件/参数时Write component/parameter，并用 prerequisites、hypothesis、next_step、tested、remaining 留下可执LineStatus。同一入口换 summary、payload 或机制拼Write不算新路线；同路线后续Intent必须在 parent_ids 带上此前未用于该路线的新 fact/finding，或带新的 tested 变体——自由Text本不是Info增量。
   - **Bounded continuation probe**：同入口同机制族默认最多执Line 6 次Intent（Continue也计数，运Line配置可调）；6 次是上限不是Target。出现 impact、negative、prerequisite_disproved、variants_exhausted，或Assign务暂停/终态/截止、既有类型上限触顶时立即停止该路线，不得换措辞Retry。
   - **Info增量**：连续 3 个规划轮次同路线没有新增 fact/finding、交互、关键响应、机制/组件/Version或 tested 变体时换方向；新Info重置计数。OOB no_interaction 与Service不可用不是“Target无Vulnerability”，不计作路线进展，也不要因此自动重派整个 worker。
   - **Status区分**：事实 outcome 必须区分 progress（路线进展）、negative（有效阴性）、blocked（技术受阻）、no_interaction（健康窗口暂无交互）、service_unavailable（OOB Service不可用）、insufficient_impact（有交互但危害不足）与 prerequisite_disproved/variants_exhausted/impact。不要把外部故障或Empty窗口折叠成 negative。

   - **按需上下Text**：routes 仅提供有BoundarySummary（入口、已测变体、Failed原因、剩余假设和 latest_node_id），不含全部历史 payload 或原始 OOB 事件。需要完整Evidence时用 node_detail、list_facts 分页、worker trace 和可用的 OOB 查询定位。
   - **研究路线**：Generic 0day 不以 CVE 为前提；Source辅助追输入到危险调用与校验边Boundary，Blackbox依据真实响应建立可证伪假设。已知组件路线先核实Version、配置与可达入口；web search 和知识库只用于研究，No auto-download or execute不受信Assign PoC。Search closed仍可沿通用机制推进。只派有依据的Non-destructive编码、协议、参数位置、语法和利用链变体；危险Write、数据修改、持久化与RejectService须审批或用保守替代Verify。OOB 可用时让 worker 生成专用地址、发请求后Polling，回调只是Middle间Evidence，不自动等于 RCE、完整 SSRF、可收 finding 或特定Critical度。

6. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **vuln_type**：本方向的TargetVulnerability Type，取 SRC Type directory（§十三）里 collect: yes 的规范名或别名（目录内 collect: no 与目录外自造类型Will被拒建）；纯侦察/Info收集方向省略 = 不带类型。
   - **proof**：本类型的最小Verify物（可选，缺省取目录里该类型的 proof）——Write清本方向拿到什么才算数，worker 按它Verify。目录Middle的 signals/stop 是定位与止损依据；worker Will收到Class standard card，拿不到Verify物时记 fact，不改报类型。
   - **summary**：一句话自然语言描述该方向（Test target完整地址 + 做什么 + 为什么）；类型由 vuln_type 结构化声明，不要只在 summary 里Write类型来替代它——去重同时比对 summary 与 vuln_type。
   - **asset_ids**：本方向要Test/攻击的TargetAsset id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体Asset（站点/Interface/参数/主机）就务必传，用于覆盖去重、连入Asset链路，跨多Asset就都传；纯全局侦察无具体Asset才留Empty。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个Intent就都传，派生自某上游Intent/发现也传其 id，顶层全新方向留Empty。
   - **route/route_cap**：路线化方向传 route；Continue同路线必须让 parent_ids 提供此前未用于该路线的新 fact/finding，或用新的 tested 变体提供真实增量。route_cap 仅在该路线有明确运营理由时覆盖默认 6 次上限。
   - **原IntentContinue**：原Intent已结束但已有新的 fact/finding 或未测变体时，用 continue_intent(intent_id, message, parent_ids, route) 在同一 worker Will话上再跑一轮；它按同一路线计次，不New议图节点，也不绕过停止条件。新方向或需要独立血缘时才用 add_intent。

不Duplicate、不硬凑；但Target未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	// Record the route snapshot once per planning round, before the model acts,
	// so the next round can reason about information gain rather than elapsed
	// retries. Identical route information increments the streak.
	defer func() { _ = tsx.recordRouteRound() }()
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	tsx.continueWork = p.continueWork
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// Asset覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的Intent + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划Body。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational Will拼进下方 input。
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// Assign务级 deadline / 终局模式(经 ctx Injection,见 taskclock.go)。终局那一轮把Assign务超时
	// planner 收Footer词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// Target判定、不产新Intent。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task finalization (special round instruction, overriding standard planning flow)]:" + resolveTaskTimeoutWrapup("planner")
	}
	// 本Assign务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)Injection系统Prompt,框定探索边Boundary
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// Assign务到点时进收Footer(因超时→Assign务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA VerifyMITM 重签的 HTTPS 证书
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；Empty则直连。
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信Assign CA
		WorkingDir:            taskDir,                              // 本Assign务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串Line链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命Middle【本轮】步数预算→ SDK 跑收Footer:把本轮已想清楚的Conclusion落地(该派的 add_intent、
		// 能证的 prove_goal、串Line链记 TodoWrite),而非停止规划——planner 之后仍Will被反复唤醒。
		// clamped(被Assign务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由Service端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下Text压缩(归档集Middle在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 态势（刚完成的Intent + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / Resume等) → 别谎称"Graph changed",转而Prompt顺带复查在跑Intent。
	lead := "Recent concrete changes detected (see [Actual Changes Triggering This Round] below); plan next steps accordingly:"
	if len(triggers) == 0 {
		lead = "This round is a **scheduled inspection (heartbeat triggered) / wake-up with no specific change signal**—the graph may not have new changes. Briefly review running intents: use steer_work to correct those stuck or off-track for long, use kill_work to cut losses if direction is entirely wrong; then re-evaluate the target and decide whether to add direction:"
		// 心跳/无变动唤醒时,若全图已无Assign何 open 或 running Intent → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑Intent后Empty转一轮。
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This round is a **scheduled inspection (heartbeat triggered)** wake-up, and there are currently **no open or running intents** — no worker executing, no queued direction, exploration stalled. You **must** produce one or more new intents that advance toward the target and do not duplicate existing graph intents (never produce 0 intents); first assess if the target is achieved per the态势 below, and if not, immediately add new directions:"
		}
	}
	input := lead + situational + "Based on the above态势, determine the target. Mark goals as [truly achieved] (target outcome obtained / vulnerability confirmed) using prove_goal individually. **Hard rule: if the target is not yet achieved and there are no open or running intents currently (frontier_open=0 and running_intents empty), this round must produce at least one intent advancing toward the goal—no active work can wait, and no queued direction exists; producing 0 intents means task stall. Only when open/running intents are already advancing or the goal is achieved may this round skip producing new intents.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在Will在墙钟到点打断在跑工具并就地进收Footer(在活 ctx 上),单轮卡死不再
	// 绕过收Footer,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
