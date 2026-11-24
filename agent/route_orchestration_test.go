package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 票 02：主 planner/worker 编排入口的确定性Test。模型替身只发出固定工具调用，
// OOB Service用 fakeSession；这里Verify路线Create、带外事实、Info增量续探与停止条件
// 能在真实 Plan/Execute 路径上协同，不Verify真实模型效果或真实Target检出率。

type scriptedTurn struct {
	events []llm.StreamEvent
}

type scriptedProvider struct {
	mu             sync.Mutex
	turns          []scriptedTurn
	next           int
	reqs           []llm.CompletionRequest
	lastToolResult string
}

func (p *scriptedProvider) add(events ...llm.StreamEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.turns = append(p.turns, scriptedTurn{events: events})
}

func (p *scriptedProvider) requestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

func (p *scriptedProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
	for i := len(req.Messages) - 1; i >= 0; i-- {
		for j := len(req.Messages[i].Content) - 1; j >= 0; j-- {
			block := req.Messages[i].Content[j]
			if block.Type == llm.BlockToolResult {
				p.lastToolResult = ""
				for _, c := range block.Content {
					p.lastToolResult += c.Text
				}
				i = -1
				break
			}
		}
	}
	if p.next >= len(p.turns) {
		return func(yield func(llm.StreamEvent, error) bool) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
	events := p.turns[p.next].events
	p.next++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func toolTurn(id, name string, input any) []llm.StreamEvent {
	raw, _ := json.Marshal(input)
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: string(raw)},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		{Type: llm.SEMessageStop},
	}
}

func textTurn(text string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: text},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}
}

func routeIntentPayload(t *testing.T, ts *db.ExplorationStore, id int64) map[string]any {
	t.Helper()
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("读取Intent %d Failed: %v", id, err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func oobFactFrom(t *testing.T, ts *db.ExplorationStore, intentID int64) (int64, map[string]any) {
	t.Helper()
	ids, err := ts.FactsYielded(intentID)
	if err != nil || len(ids) == 0 {
		t.Fatalf("Intent %d 未产生 OOB 事实: %v %v", intentID, ids, err)
	}
	n, err := ts.GetNode(ids[0])
	if err != nil || n == nil {
		t.Fatalf("读取 OOB 事实 %d Failed: %v", ids[0], err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return ids[0], p
}

func TestRouteOrchestrationOOBEvidenceContinuesOnceThenStops(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("route orchestration", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()

	provider := &scriptedProvider{}
	route := map[string]any{
		"entry":         "https://example.test/import",
		"family":        "deserialization",
		"component":     "custom-parser",
		"parameter":     "payload",
		"prerequisites": []string{"user-controlled payload reaches parser"},
		"hypothesis":    "parser resolves external callbacks",
		"next_step":     "deliver DNS gadget and poll OOB",
		"tested":        []string{"baseline"},
		"remaining":     []string{"dns gadget"},
	}
	provider.add(toolTurn("p1", "add_intent", map[string]any{
		"summary": "Validate custom deserialization entry",
		"route":   route,
	})...)
	provider.add(textTurn("Route created")...)

	planner := NewPlanner(provider, "test-model", workDir, nil, 0, 6)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatalf("planner First roundFailed: %v", err)
	}
	intents, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("First round应Create一条路线Intent: %v %v", intents, err)
	}
	firstIntent := intents[0]
	if p := routeIntentPayload(t, ts, firstIntent.ID); p["route"] == nil {
		t.Fatalf("Route not persisted: %+v", p)
	}

	provider.add(toolTurn("w1", "oob_generate", map[string]any{"count": 1})...)
	provider.add(toolTurn("w2", "oob_poll", map[string]any{"wait": 1})...)
	provider.add(textTurn("Received out-of-band callback; fact recorded")...)
	session := &fakeSession{url: "nonce.example.test"}
	session.interactions = []OOBInteraction{{Protocol: "dns", UniqueID: "probe-1", Remote: "198.51.100.9"}}
	worker := NewWorker(provider, "test-model", workDir, nil, 0, 6)
	sessionCreates, sessionCleanups := 0, 0
	worker.SetOOBSessionFactory(func() (oobSession, func(), error) {
		sessionCreates++
		return session, func() { sessionCleanups++ }, nil
	})
	if _, _, err := worker.Execute(t.Context(), "worker-1", task.ID, nil, ts, firstIntent, nil, nil, nil, nil); err != nil {
		t.Fatalf("worker 执LineFailed: %v", err)
	}
	if got := len(session.generated); got != 1 {
		t.Fatalf("Worker should generate one OOB address, got %d", got)
	}
	if sessionCreates != 1 || sessionCleanups != 1 {
		t.Fatalf("Each worker run should create and clean up one OOB session, got create=%d cleanup=%d", sessionCreates, sessionCleanups)
	}
	if err := ts.SetIntentState(firstIntent.ID, "done"); err != nil {
		t.Fatal(err)
	}
	oobFactID, oobPayload := oobFactFrom(t, ts, firstIntent.ID)
	if oobPayload["outcome"] != "progress" {
		t.Fatalf("Callback fact should be progress: %+v", oobPayload)
	}

	continuedRoute := map[string]any{
		"entry":         "https://EXAMPLE.test/import?url=next",
		"family":        "DESERIALIZATION",
		"component":     "CUSTOM-PARSER",
		"parameter":     "payload",
		"prerequisites": []string{"user-controlled payload reaches parser"},
		"hypothesis":    "回连Confirmed，继续Upgrade到Command execution",
		"next_step":     "deliver HTTP gadget and request internal content",
		"tested":        []string{"baseline", "dns-gadget"},
		"remaining":     []string{"http gadget"},
	}
	provider.add(toolTurn("p2", "add_intent", map[string]any{
		"summary":    "Use OOB facts to continue probing deserialization risks",
		"parent_ids": []int64{oobFactID},
		"route":      continuedRoute,
	})...)
	provider.add(textTurn("Resumed once")...)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatalf("planner 第二轮Failed: %v", err)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 2 {
		t.Fatalf("OOB 新事实应允许一次续探，Intent数=%d err=%v", len(intents), err)
	}
	secondID := intents[0].ID
	if secondID == firstIntent.ID {
		t.Fatalf("第二轮应Create新的续探Intent")
	}
	second := intents[0]
	provider.add(toolTurn("w3", "oob_poll", map[string]any{"wait": 1})...)
	provider.add(textTurn("Continue probe with evidence-based stop")...)
	continuedSession := &fakeSession{url: "nonce.example.test"}
	worker2 := NewWorker(provider, "test-model", workDir, nil, 0, 6)
	worker2.SetOOBSessionFactory(func() (oobSession, func(), error) {
		return continuedSession, func() {}, nil
	})
	if _, _, err := worker2.Execute(t.Context(), "worker-2", task.ID, nil, ts, second, nil, nil, nil, nil); err != nil {
		t.Fatalf("第二Intent执LineFailed: %v", err)
	}
	if got := len(continuedSession.generated); got != 0 {
		t.Fatalf("续探应复用事实而不是Duplicate生成地址，got %d", got)
	}
	if err := ts.SetIntentState(secondID, "done"); err != nil {
		t.Fatal(err)
	}

	// 不改 tested、不提供新 parent：即使换 summary/next_step 也必须被拒。
	provider.add(toolTurn("p3", "add_intent", map[string]any{
		"summary": "Third attempt换措辞Duplicate同一 payload",
		"route": map[string]any{
			"entry":     "https://example.test/import",
			"family":    "deserialization",
			"component": "custom-parser",
			"parameter": "payload",
			"next_step": "Resubmit same DNS gadget",
			"tested":    []string{"baseline", "dns-gadget"},
		},
	})...)
	provider.add(textTurn("原样Retry")...)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatalf("planner 第三轮Failed: %v", err)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 2 {
		t.Fatalf("无新增事实/变体的DuplicateIntent应被Reject，Intent数=%d err=%v", len(intents), err)
	}
	// planner 的Reject是工具结果；模型后续仍应收到一次Reject反馈并正常结束，
	// 而不是把工具错误当成 Go error Interrupt整轮规划。
	if provider.requestCount() == 0 {
		t.Fatal("Script provider received no requests")
	}
	if !strings.Contains(provider.lastToolResult, "不算Info增量") {
		t.Fatalf("Duplicate路线Intent应带明确Reject原因，got %q", provider.lastToolResult)
	}
}

func TestRouteOrchestrationImpactStopsContinuation(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("route impact stop", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()
	route := map[string]any{
		"entry":     "https://example.test/upload",
		"family":    "file_upload",
		"component": "custom-uploader",
	}
	provider := &scriptedProvider{}
	provider.add(toolTurn("p1", "add_intent", map[string]any{"summary": "Verify upload chain", "route": route})...)
	provider.add(textTurn("Route created")...)
	planner := NewPlanner(provider, "test-model", workDir, nil, 0, 6)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	intents, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("应Create一条Intent: %v %v", intents, err)
	}
	firstID := intents[0].ID
	impact := map[string]any{
		"summary":    "Upload chain confirmed command execution",
		"confidence": "observed",
		"route": map[string]any{
			"entry":     "https://example.test/upload",
			"family":    "file_upload",
			"component": "custom-uploader",
			"outcome":   "impact",
			"reason":    "Webshell",
		},
	}
	raw, _ := json.Marshal(impact)
	result, err := NewToolSet(ts, "worker-1").recordFact().Call(t.Context(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("记录 impact Failed: %v %s", err, result.Flatten())
	}
	if err := ts.SetIntentState(firstID, "done"); err != nil {
		t.Fatal(err)
	}
	provider.add(toolTurn("p2", "add_intent", map[string]any{
		"summary": "Retrying after vulnerability confirmed",
		"route":   map[string]any{"entry": "https://example.test/upload", "family": "file_upload", "component": "custom-uploader", "next_step": "Another bypass"},
	})...)
	provider.add(textTurn("Attempting to continue exploration")...)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatalf("planner 第二轮Failed: %v", err)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("impact 后不得再建同路线Intent，Intent数=%d err=%v", len(intents), err)
	}
	states := NewToolSet(ts, "planner").routeStates()
	state := states[routeIdentity("https://example.test/upload", "file_upload", "custom-uploader", "")]
	if state == nil || !state.Stopped || state.Outcome != "impact" {
		t.Fatalf("impact 停止Status未Resume: %+v", state)
	}
}

func TestRouteOrchestrationNoInteractionDoesNotRetryWorker(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("route no interaction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()
	route := map[string]any{"entry": "https://example.test/import", "family": "ssrf", "component": "custom-fetcher"}
	provider := &scriptedProvider{}
	provider.add(toolTurn("p1", "add_intent", map[string]any{"summary": "SSRF route", "route": route})...)
	provider.add(textTurn("Route created")...)
	planner := NewPlanner(provider, "test-model", workDir, nil, 0, 6)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	intents, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("应Create一条Intent: %v %v", intents, err)
	}
	firstIntent := intents[0]
	provider.add(toolTurn("w1", "oob_generate", map[string]any{"count": 1})...)
	provider.add(toolTurn("w2", "oob_poll", map[string]any{"wait": 1})...)
	provider.add(textTurn("Empty health window, recorded no_interaction")...)
	worker := NewWorker(provider, "test-model", workDir, nil, 0, 6)
	sessionCreates := 0
	worker.SetOOBSessionFactory(func() (oobSession, func(), error) {
		sessionCreates++
		return &fakeSession{url: "nonce.example.test"}, func() {}, nil
	})
	if _, _, err := worker.Execute(t.Context(), "worker-1", task.ID, nil, ts, firstIntent, nil, nil, nil, nil); err != nil {
		t.Fatalf("worker 执LineFailed: %v", err)
	}
	if sessionCreates != 1 {
		t.Fatalf("健康Empty窗口不应自动Re-run worker，OOB Will话Create次数=%d", sessionCreates)
	}
	if err := ts.SetIntentState(firstIntent.ID, "done"); err != nil {
		t.Fatal(err)
	}
	oobFactID, oobPayload := oobFactFrom(t, ts, firstIntent.ID)
	if oobPayload["outcome"] != "no_interaction" {
		t.Fatalf("Healthy empty window should retain no_interaction: %+v", oobPayload)
	}
	provider.add(toolTurn("p2", "add_intent", map[string]any{
		"summary":    "Empty窗口后Re-run同一 payload",
		"parent_ids": []int64{oobFactID},
		"route":      map[string]any{"entry": "https://example.test/import", "family": "ssrf", "component": "custom-fetcher", "next_step": "Re-run"},
	})...)
	provider.add(textTurn("尝试Re-run")...)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("no_interaction 不得触发自动Re-run，Intent数=%d err=%v", len(intents), err)
	}
	if sessionCreates != 1 {
		t.Fatalf("Planning round should not reopen OOB session, got %d", sessionCreates)
	}
}

func TestRouteOrchestrationOriginalIntentContinuesThenStops(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("route original continuation", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	workDir := t.TempDir()

	route := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "deserialization",
		"component": "custom-parser",
		"tested":    []string{"baseline"},
	}
	provider := &scriptedProvider{}
	provider.add(toolTurn("p1", "add_intent", map[string]any{"summary": "Establish route", "route": route})...)
	provider.add(textTurn("Route established")...)
	planner := NewPlanner(provider, "test-model", workDir, nil, 0, 6)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	intents, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("应Create一条路线Intent: %v %v", intents, err)
	}
	original := intents[0]

	provider.add(toolTurn("w1", "oob_generate", map[string]any{"count": 1})...)
	provider.add(toolTurn("w2", "oob_poll", map[string]any{"wait": 1})...)
	provider.add(textTurn("Received callback")...)
	session := &fakeSession{url: "nonce.example.test"}
	session.interactions = []OOBInteraction{{Protocol: "dns", UniqueID: "probe-1", Remote: "198.51.100.9"}}
	worker := NewWorker(provider, "test-model", workDir, nil, 0, 6)
	worker.SetOOBSessionFactory(func() (oobSession, func(), error) { return session, func() {}, nil })
	if _, _, err := worker.Execute(t.Context(), "worker-1", task.ID, nil, ts, original, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(original.ID, "done"); err != nil {
		t.Fatal(err)
	}
	oobFactID, _ := oobFactFrom(t, ts, original.ID)

	provider.add(toolTurn("p2", "continue_intent", map[string]any{
		"intent_id":  original.ID,
		"message":    "回调Confirmed，继续Upgrade到Command execution",
		"parent_ids": []int64{oobFactID},
		"route":      route,
	})...)
	provider.add(textTurn("通过原IntentContinue")...)
	continued := 0
	planner.SetContinueWork(func(intentID int64, msg string) error {
		continued++
		if _, err := ts.CompareAndSetIntentState(intentID, "paused", "running"); err != nil {
			return err
		}
		node, err := ts.GetNode(intentID)
		if err != nil || node == nil {
			return fmt.Errorf("读取ContinueIntentFailed: %w", err)
		}
		impact := map[string]any{
			"summary":    "Continue run confirming command execution",
			"confidence": "observed",
			"intent_id":  intentID,
			"route": map[string]any{
				"entry":     "https://example.test/import",
				"family":    "deserialization",
				"component": "custom-parser",
				"outcome":   "impact",
			},
		}
		raw, _ := json.Marshal(impact)
		if res, err := NewToolSet(ts, "worker-2").recordFact().Call(t.Context(), raw, nil); err != nil || res.IsError {
			return fmt.Errorf("Continue记录ImpactFailed: %v %s", err, res.Flatten())
		}
		if _, _, err := worker.ExecuteWithMessage(t.Context(), "worker-2", task.ID, nil, ts, node, nil, nil, nil, nil, "req-1", msg); err != nil {
			return err
		}
		return ts.SetIntentState(intentID, "done")
	})
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	if continued != 1 {
		t.Fatalf("Planner should resume via existing worker; got %d", continued)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("原IntentContinue不应NewIntent，Intent数=%d err=%v", len(intents), err)
	}
	state := NewToolSet(ts, "planner").routeStates()[routeIdentity("https://example.test/import", "deserialization", "custom-parser", "")]
	if state == nil || !state.Stopped || state.Outcome != "impact" {
		t.Fatalf("Impact after continuation should stop the route: %+v", state)
	}

	provider.add(toolTurn("p3", "add_intent", map[string]any{"summary": "Impact后再换词Retry", "route": route})...)
	provider.add(textTurn("Stop on halt conditions")...)
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil); err != nil {
		t.Fatal(err)
	}
	intents, err = ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(intents) != 1 {
		t.Fatalf("已证实Impact后不得再建同路线Intent，Intent数=%d err=%v", len(intents), err)
	}
	if !strings.Contains(provider.lastToolResult, "Stop confirmed") {
		t.Fatalf("Stop reason must be returned to model; got %q", provider.lastToolResult)
	}
}

func TestWorkerOOBUnavailableIsExplicitAndNonBlocking(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("oob unavailable", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "Local check does not require OOB"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatal(err)
	}
	provider := &scriptedProvider{}
	provider.add(textTurn("Local check complete")...)
	worker := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 6)
	calls := 0
	worker.SetOOBSessionFactory(func() (oobSession, func(), error) {
		calls++
		return nil, nil, errors.New("OOB Service配置错误")
	})
	terminal, _, err := worker.Execute(t.Context(), "worker-1", task.ID, nil, ts, intent, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("OOB 装配Failed不应Interrupt worker: %v", err)
	}
	if terminal == "" {
		t.Fatal("Worker should terminate normally")
	}
	if calls != 1 {
		t.Fatalf("OOB factory should invoke exactly once per run, got %d", calls)
	}
	if provider.requestCount() != 1 {
		t.Fatalf("Worker should request model once normally, got %d", provider.requestCount())
	}
	req := provider.reqs[0]
	system := strings.Join(req.System, "\n")
	if !strings.Contains(system, "OOB unavailable") {
		t.Fatalf("系统Prompt应明确 OOB unavailable: %q", system)
	}
	if strings.Contains(system, "Call oob_generate first") {
		t.Fatalf("When OOB unavailable, do not advertise OOB tools: %q", system)
	}
	for _, tool := range req.Tools {
		if tool.Name == "oob_generate" || tool.Name == "oob_poll" {
			t.Fatalf("OOB 装配Failed时不应暴露 %s", tool.Name)
		}
	}
}
