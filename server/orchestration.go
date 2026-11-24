package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/recipes"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 本Text件实现 P2「跨Assign务编排工具集」(docs/跑分编排 §2 P2)。这些是 host 工具——需要
// 访问 Manager(Assign意Assign务的 Store)、Engine(暂停)、以及建Assign务流程,所以住在 server 层。
// 读类工具把「现有 per-task 工具」重定向到TargetAssign务的 store 上跑(建一个临时 ToolSet
// 并 Call 其对应工具),从而复用完全相同的逻辑;控制类(spawn/pause)直接调 Manager/Engine。
// 它们像流量工具一样 seed 进 tools 表、按 agent 绑定(只绑给编排 agent 才可见)。

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // 平台操作工具(建改 skill/工具/MCP，给 Auto 用)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] load failed: %v", err)
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	loaded, recipeErrors := recipes.Load(config.RuntimeOptions().RecipeDir)
	for _, err := range recipeErrors {
		log.Printf("[recipes] %v", err)
	}
	for _, recipe := range loaded {
		tool := recipe.Tool()
		tools = append(tools, tool)
		agents := recipe.Agents
		if len(agents) == 0 {
			agents = []string{"worker", "retester"}
		}
		deferred[tool.Name()] = agents
	}
	if s.visionProfileID() > 0 {
		tools = append(tools, &visionScopedTool{s.visionTool()})
	}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("Task not found:" + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 通用唤醒（无专用回调的Write操作走它；读工具为 no-op）
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 记一条「Human added N strategic prompts: …」触发并唤醒 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/runtime/parent_task/llm_profile) so the orchestrator can maintain global awareness, identify tasks stuck too long, and see which LLM each uses. Runtime: active = creation to now; terminal = creation to last activity (seconds). llm_profile: the config name used by the task planner/worker; (active config) = follows global active config.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(Activate config)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d (deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List available LLM profiles: id, name, model, format, is_active. Use id to assign a dedicated LLM to spawn_task's llm_profile_id parameter for subtasks (e.g., cheap model for reconnaissance, strong model for exploitation). Excludes API keys.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a new subtask and launch the exploration engine, returning task_id. Use this to dispatch a single item (e.g., a question or target) as an independent task. parent_ref is optional: provide the parent task id linked by the current orchestration for parent-child association.",
		objSchema(map[string]any{
			"description":            strParam("Task description (short title)"),
			"goal":                   strParam("Task goal (what to achieve)"),
			"parent_ref":             strParam("Optional: parent task id (for parent-child association)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("Optional: read inherited source task ids (max %d). Child tasks may read assets/conclusions from these tasks as a starting point; unlike the parent_ref pointer, this is content inheritance.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "Optional: Specify the LLM config id for this subtask's planner/worker (see"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "Optional: task-level timeout (seconds). Triggers graceful shutdown and enters timeout terminal state after expiry; empty or 0 = unlimited"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "Optional: planner heartbeat interval (seconds). Triggers a planning round when elapsed since last plan completion/task start meets this value with no intervening trigger (deadlock recovery + wake idle workers). Empty or 0 defaults to 600 (10min)."},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "Optional: enable for simple tasks to directly issue a seed intent (content = description + target) at creation, letting the worker skip the initial planner round and start testing immediately; defaults to false (standard plan-then-execute flow)."},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Unnamed task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 只读继承来源Assign务：数量上限 + 每个 id 有效/去重/存在，校验规则与 HTTP 建Assign务一致。
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("Associated tasks max %d selections", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("Associated task id invalid or duplicate"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("Linked task #%d not found", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM config #%d missing or API Key not set", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// 共享的建后流程,与 HTTP 建Assign务(server.go createTask)复用同一段 launchTask:
			// seed + 后台可见地做Target分解(第0轮/LLM步骤/逐条goal) + engine.Run。
			// seed_first_intent 默认 false(标准先规划再执Line);简单Assign务可开启直接下发一 work Test。
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause a specific task (stop its planner/worker loop).",
		objSchema(map[string]any{"task_id": strParam("Task ID to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("Task not found:" + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Fetch overview of specified task's exploration graph (same as graph_overview: asset count/frontier/discovered/coverage etc.), specifying task_id.",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read confirmed vulnerabilities for a specified task (including flags/PoCs; each entry has id/task_id/intent_id/vulnclass/severity/summary/status), specifying the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject strategic prompt into specified task (planner reads it on next intent generation)"+
		"★Priority batch: submit multiple hints via a hints array in one call (returns an ids array, same length and order as hints; failed items get id=0); for single hints, omit hints and pass only the top-level text.",
		objSchema(map[string]any{
			"task_id":      strParam("Task id"),
			"hints":        map[string]any{"type": "array", "description": "Priority: use this array of hints; each element shares the same fields as the root (text, asset_ids, traffic_refs).", "items": objSchema(map[string]any{"text": strParam("Prompt"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[Single] prompt content"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Anchored asset id(s) (optional, 0/1/multiple; asset ids within this task)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"Inspect the execution trace of a specific work (intent) within a task: use get_task_worker_trace(task_id, intent_id) for step summaries, then fetch full content for specific steps with step_ids=[...] (max 5 steps per call; extra steps return only the first 5).",
		objSchema(map[string]any{
			"task_id":   strParam("Task id"),
			"intent_id": map[string]any{"type": "integer", "description": "Intent id (work within this task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Optional: step id(s) to fetch full content (max 5 per call; extra ids return only the first 5, with the rest listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List which works (intents) ran in a specified task and their step counts to identify which works are worth reviewing (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search all work execution steps in the specified task by keyword (returns matched step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("Task id"), "q": strParam("Search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of a specific exploration graph node in a designated task (findings/facts/intents/goals: summary + details/evidence/PoC). The id is the exploration node id (e.g., from report_finding return or list_task_findings). Use it to retrieve complete evidence for a vulnerability before writing the report.",
		objSchema(map[string]any{
			"task_id": strParam("Task id"),
			"id":      map[string]any{"type": "integer", "description": "Explore graph node id (not asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [Detailed Report] (full Markdown, replacing old content entirely) for registered vulnerabilities. Pass the finding_id returned by report_finding (the numeric id from 'finding recorded: <id>'). The report structure must strictly follow the ten-section skeleton from your system prompt, and must include ## Vulnerability Name, ## Proof of Concept (POC) Steps, ## Impact, ## Remediation four sections (exact title lines, each on its own line); missing sections or exceeding 300 lines will reject the entry. Recommended length ≤120 lines: evidence should be carried via associated traffic and key fragments, not by dumping full packet payloads.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "Target vulnerability id (id returned by report_finding)"},
			"report":           strParam("Full detailed report, Markdown format, following system prompt ten-section skeleton, recommended ≤120 lines"),
			"evidence_version": map[string]any{"type": "integer", "description": "Evidence version returned by get_finding_traffic; used to prevent report overwriting new evidence changes"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // 复用「数Word或数WordWord符串」解析
			if nodeID <= 0 {
				return actool.Errorf("finding_id invalid"), nil
			}
			if err := validateFindingReport(a.Report); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("No vulnerability record found for finding_id=%d (register it first via report_finding)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (它天生用来
	// 操作平台)。SeedTool 首插入生效;老库已 seed 的Line由 seedAutoDefaultBindings 补绑。
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	s.refreshBuiltinToolSchemas()
	s.seedRouteGuidanceToolSchema()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces 从 worker 默认解绑(一次性)
	s.seedWorkerReadbackRebind()  // Remediate旧迁移误删：把 search_all_worker_traces/get_worker_trace/node_detail 补绑回 worker(一次性)
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()               // goals:Target type aligned to collectable directory(一次性)
	s.reseedMainAgentPrompt()           // mainagent:Direct-inject intent aligned to type directory(一次性)
	s.reseedPlannerPrompt()             // planner:类型化Intent与 type_coverage(一次性)
	s.reseedWorkerPrompt()              // worker:标准卡与类型锚定(一次性)
	s.reseedPentestPrompt()             // pentest:目录驱动独立挖掘(一次性)
	s.seedReporterAgent()               // 预置「Report generation」agent + 工具绑定 + finding 触发器(一次性)
	s.upgradeReporterTriggerMessage()   // 老库补迁移:让 reporter 回传 evidence_version(一次性)
	s.upgradeReporterTriggerMessageV2() // 老库补迁移:触发消息补报告骨架提醒(一次性)
	s.reseedReporterPrompt()            // reporter Prompt词重Write为 SRC 提交稿标准(一次性)
	s.seedFindingTrafficTools()         // 增加可选Evidence参数及只读Evidence工具，保留用户配置
	s.seedFindingReportFields()         // report_finding 增加交付报告分节Word段(description/impact/remediation/session)
	s.seedFindingWorkflowTools()
	// 注：pentest 的默认工具绑定无需迁移——BuiltinToolSeeds 在全新初始化时就把
	// list_assets/insert_assets/report_finding/list_findings/list_companies 连同
	// pentest 一起 seed 好了（项目尚无旧库，不做迁移）。
}

// Only insert the newly introduced optional fields. Existing schema edits,
// descriptions, enabled flags and bindings remain owned by the user.
func (s *Server) seedRouteGuidanceToolSchema() {
	const flag = "route_guidance_tool_schema_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "add_intent" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			return
		}
		for _, path := range []string{"$.properties.route", "$.properties.priority_reason", "$.properties.route.properties.priority_basis"} {
			_, err = s.m.pg.Exec(`UPDATE tools SET schema=json_insert(schema,$1,json_extract($2,$1)),updated_at=now()
WHERE key='add_intent' AND system AND json_type(schema,$1) IS NULL`, path, string(raw))
			if err != nil {
				log.Printf("[tools] upgrade route guidance schema: %v", err)
				return
			}
		}
		_ = s.m.pg.SetSetting(flag, "true")
		return
	}
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task 的 llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v8_report_skeleton"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// 同时把部分内置 agent 工具刷成代码默认：
	//   - goal_met：旧库 seed 的描述带“结束本轮规划”的误导，Will让 planner 把它当成
	//     “结束Empty轮”的手段、刚开跑就误判整个Assign务完成。
	//   - insert_assets：新增 related 入参(标记Asset是No与当前Assign务相关、决定是No入覆盖度)，
	//     SeedTool 首插入only，旧库已 seed 的 schema No则收不到这个新参数。
	//   - list_facts：改为分页，新增 limit/before/q 入参；旧库已 seed 的Empty schema No则
	//     在工具管理页显示「无参数」，模型也拿不到这几个参数说明。
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] orchestration/platform tool schema refreshed to code defaults (one-time).")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met unbind from planner failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedPromptToDefault 是各 reseedXxxPrompt 的共享实现：把指定 agent 的Prompt词
// 刷成【当前代码默认】。SeedPromptIfEmpty 首插入 only，旧库已有的Version收不到代码
// 默认的后续变更，故用Version管理【追加一个新Version】并切过去(ResetPromptToDefault)，
// 只Upgrade系统内置Version，自定义Version保持当前Content。settings flag 守卫 →
// 只做一次，以后默认再变就 bump 各自的 flag；无论成功与No只尝试一次。全新库
// 无需处理：尚未建 agent Line时由 seedPrompts/seedXxx 直接 seed 最新默认；当前
// Version已等于代码默认时短路，不追加DuplicateVersion。
func (s *Server) reseedPromptToDefault(agentKey, flag, tmpl, doneNote string) {
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 无论成功与No只尝试一次
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return // 全新库尚未建 agent Line(或用户删过该 agent)时,seed Will直接 seed 最新默认,无需此迁移
	}
	if tmpl == "" {
		return
	}
	// 全新库已 seed 最新默认 → 当前Version已等于代码默认,不必再追加DuplicateVersion。
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if builtin, err := s.m.pg.CurrentPromptIsBuiltin(a.ID); err != nil || !builtin {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] %s prompt refresh to new default failed: %v", agentKey, err)
		return
	}
	log.Printf("[prompts] Prompt %s appended new default version (%s, one-time)", agentKey, doneNote)
}

// reseedGoalsPrompt 对齐Type directoryMiddle collect: yes 的Target清单；默认再变时 bump flag。
func (s *Server) reseedGoalsPrompt() {
	s.reseedPromptToDefault("goals", "goals_prompt_src_mining_v4", agent.BuiltinPromptSeeds()["goals"], "Target type aligned to collectable directory")
}

// reseedMainAgentPrompt 对齐人工直投Intent的类型、Verify物与覆盖态势约束。
func (s *Server) reseedMainAgentPrompt() {
	s.reseedPromptToDefault("mainagent", "mainagent_prompt_src_mining_v3", agent.BuiltinPromptSeeds()["mainagent"], "Direct-inject intent aligned to type directory")
}

// reseedPlannerPrompt 对齐类型化Intent、标准卡与 type_coverage 规划反馈。
func (s *Server) reseedPlannerPrompt() {
	s.reseedPromptToDefault("planner", "planner_prompt_src_mining_v7", agent.BuiltinPromptSeeds()["planner"], "High-value routes with bounded research")
}

// reseedWorkerPrompt 对齐Class standard card、Verify物止损与Intent类型锚定。
func (s *Server) reseedWorkerPrompt() {
	s.reseedPromptToDefault("worker", "worker_prompt_src_mining_v9", agent.BuiltinPromptSeeds()["worker"], "High-value routes with bounded research")
}

// reseedPentestPrompt 对齐独立挖掘的可收Type directory与Verify物、Stop-loss line。
func (s *Server) reseedPentestPrompt() {
	s.reseedPromptToDefault("pentest", "pentest_prompt_src_mining_v3", agent.BuiltinPromptSeeds()["pentest"], "Independent mining aligned to type directory")
}

// reporterToolCallMessage 必须无条件要求先读一次 get_finding_traffic 再Write报告。
// 该工具是只读的、「不依赖捕获开关」,自动绑定关不关都能读到人工绑定的Evidence。若这里
// Write成「启用自动绑定才读」,默认关闭配置下 reporter 就不Will传 evidence_version,
// SetFindingReportVersionByNodeID 便按 legacy 语义Write -1,Vulnerability详情与 Markdown 导出
// 从此常驻「Evidence已变更，报告Pending update」,而 UI 上没有Assign何入口能把它清掉。
const reporterToolCallMessage = "A vulnerability was just registered via report_finding. Read the returned JSON's finding_id (independent vulnerability record ID) and finding_node_id (exploration-node ID)," +
	"First call get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal; proceed with the report as usual)." +
	"If auto-binding is enabled in the run directive, verify and associate this vulnerability's traffic before reading. Use finding_node_id for node details." +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=read_actual_version) to persist," +
	"evidence_version is required; otherwise the report will be permanently marked as pending update." +
	"Report structure must strictly follow the ten-section skeleton from your system prompt; missing required sections (## Vulnerability Name / ## Proof of Concept (POC) /" +
	"No on-site re-scanning: Do not initiate new network requests or re-verify vulnerabilities; run budget is limited, spend all time on report writing. For facts, read exploration-node conclusions via get_task_node_detail." +
	"Body must not contain internal tool names, worker names, or version numbers; use natural language for readers. Avoid mixing numbering styles."

// 旧版触发消息(骨架提醒版，无预算纪律)。只有仍与它逐Word相同的记录才Will被迁移覆盖，用户改过的保持原样。
const reporterToolCallMessageV2 = "A vulnerability was just registered via report_finding. Read the returned JSON's finding_id (independent vulnerability record ID) and finding_node_id (exploration-node ID)," +
	"First call get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal; proceed with the report as usual)." +
	"If auto-binding is enabled in the run directive, verify and associate this vulnerability's traffic before reading. Use finding_node_id for node details." +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=read_actual_version) to persist," +
	"evidence_version is required; otherwise the report will be permanently marked as pending update." +
	"Report structure must strictly follow the ten-section skeleton from your system prompt; missing mandatory chapters (## Vulnerability Name / ## POC Steps / ## Impact / ## Remediation) will reject save. Do not mix numbering styles."

// 旧版触发消息(0.3.8 及更早)。只有仍与它逐Word相同的记录才Will被迁移覆盖，用户改过的保持原样。
const reporterToolCallMessageV1 = "A vulnerability was just registered via report_finding. Extract finding_id from the triggering context." +
	"(The number from tool return 'finding recorded: <id>') paired with task id; draft a detailed vulnerability report per your responsibility." +
	"Finally call update_finding_report(finding_id, report) to persist."

// upgradeReporterTriggerMessage 把老库里仍是默认Text案的 reporter 触发消息刷成新Version。
// seedReporterAgent 受 reporter_agent_seed_v1 守卫且只在New agent 时Write触发器，所以
// Upgrade上来的库拿不到新Text案 —— 工具 schema 由 seedFindingTrafficTools 补齐了
// evidence_version，但没有Assign何东西告诉 reporter 去用它。一次性，且只覆盖未被改动的Text案。
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 只尝试一次
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] read trigger failed: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // 用户改过或不是 finding 触发器，不动。
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] Upgrade trigger message failed: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and echoed evidence_version")
	}
}

// upgradeReporterTriggerMessageV2 把老库里仍是 evidence_version 版默认Text案的 reporter
// 触发消息刷成最新版默认Text案。每次默认Text案变更（加骨架提醒、加预算纪律）就把
// reporterToolCallMessageV2 指向上一版并 bump flag Version号，保持「只覆盖未被用户
// 改动的Text案」语义。一次性迁移。
func (s *Server) upgradeReporterTriggerMessageV2() {
	const flag = "reporter_trigger_budget_discipline_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 只尝试一次
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] read trigger failed: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV2 {
			continue // 用户改过或不是 finding 触发器，不动。
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] Upgrade trigger message failed: %v", err)
			return
		}
		log.Printf("[reporter] Trigger message upgraded to skeleton alert + budget discipline")
	}
}

// reseedReporterPrompt 把 reporter Prompt词刷成【当前代码默认】——默认Body按 SRC 提交稿
// 标准重Write(首屏判决/原始报Text PoC/Evidence密度/去 AI 腔)，v2 又做了报告瘦身：描述 ≤200 Word、
// 删「自Write叙述Line数≤Cite原TextLine数」反向激励、危害节禁Duplicate复现报Text、PoC 改 Step 式、
// Test账号节加凭据相关性规则(复现不依赖登录态就整节省略)。以后默认再变就 bump flag。
func (s *Server) reseedReporterPrompt() {
	s.reseedPromptToDefault("reporter", "reporter_prompt_concise_v2", agent.ReporterDefaultPrompt, "Report trimming: description ≤200 chars + credential relevance + no duplicate impact")
}

// seedReporterAgent 预置一个「Report generation」自定义 agent(builtin=false，可在 UI 编辑/删除)：
// 绑定 update_finding_report + Assign务查询工具，并挂一个「report_finding 被调用即触发」的
// 触发器 —— 每登记一个Vulnerability就唤起它Write详细报告。一次性(settings flag 守卫)：用户删掉后不再重建。
// 依赖：orchestration 工具已在本函数上方 SeedTool 入库，故绑定得上。
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 无论成功与No只尝试一次

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key 已被占用(用户手建过)——不覆盖
	}
	a, err := s.m.pg.CreateAgent("reporter", "Report generation",
		"Vulnerability detailed report generation: auto-triggered on finding, fetch evidence and execution trace then write Markdown report and persist.")
	if err != nil {
		log.Printf("[reporter] Failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] Seed prompt failed: %v", err)
	}
	// 触发运Line策略：parallel + none —— 一Vulnerability一报告、多个 finding 并发各Write各的。
	// merge 必须为 none：No则(默认 all)一波 finding Will被合并成一次运Line，并Line就没意义。
	// maxParallel=5：同时最多 5 个报告Will话，避免瞬时太多 LLM 调用。
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] Failed to set trigger execution policy: %v", err)
	}
	// 绑定它需要的工具：Write报告 + 读Evidence/执Line过程/态势。
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] Failed to bind tool: %v", err)
	}
	// 触发器：report_finding 被调用即触发（工具返回 "finding recorded: <id>" 带上 finding_id，
	// Task id 也在触发消息里）。
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] create trigger failed: %v", err)
	}
	log.Printf("[reporter] pre-configured 'report writing' agent + finding trigger ready")
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding default bind failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 默认绑定切换
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope default binding failed: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope unbind failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] Failed to unbind %s from worker: %v", k, err)
			return // 出错则不落 flag，下次启动Retry
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: 追加 node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] Failed to rebind review/detail tools: %v", err)
		return // 出错则不落 flag，下次启动Retry
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: 替换旧Asset工具名，加入 insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// Asset工具：Auto 操作平台常要看/登记Asset、管理公司范围。
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] Default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
