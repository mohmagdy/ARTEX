package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 票据 01：route 可选Word段接缝——add_intent / record_fact 接受结构化 route
// 对象（family/component/entry/hypothesis/next_step），原样落入节点 payload，
// 不改 SQLite schema；省略时Line为与从前完全一致。

func routeToolSet(t *testing.T) *ToolSet {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("route fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	return NewToolSet(ts, "w1")
}

func TestAddIntentRouteField(t *testing.T) {
	tsx := routeToolSet(t)
	tool := tsx.addIntent()
	raw := `{'summary':'Test Java deserialization','route':{'family':'deserialization','component':'commons-collections 3.2','entry':'/api/import','hypothesis':'YSOSERP CMS chain reachable','next_step':'Deliver payload and oob_poll'}}`
	res, err := tool.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("add_intent Failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("带 route 的Intent被拒: %s", res.Flatten())
	}
}

func TestAddIntentNoRouteUnchanged(t *testing.T) {
	tsx := routeToolSet(t)
	tool := tsx.addIntent()
	res, err := tool.Call(context.Background(), json.RawMessage(`{'summary':'Pure reconnaissance direction'}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("Omitting route should work as normal: %v %s", err, res.Flatten())
	}
}

func TestRecordFactRouteField(t *testing.T) {
	tsx := routeToolSet(t)
	tool := tsx.recordFact()
	raw := `{"summary":"OOB 回调确认 SSRF","detail":"dns 回调来自Target出口","route":{"family":"ssrf","component":"","entry":"https://t/import","hypothesis":"url 参数可外联","next_step":"Upgrade http 回调拿Content"},"confidence":"observed"}`
	res, err := tool.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("record_fact Failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("Fact with route wrongly rejected: %s", res.Flatten())
	}
}

func TestRouteRejectedForBatchScope(t *testing.T) {
	// route 只描述单条路线：批量里的每条Intent各自带 route，顶层 route 无意义，
	// 应明确Reject而不是静默套用到所有条目。
	tsx := routeToolSet(t)
	tool := tsx.addIntent()
	raw := `{"intents":[{"summary":"a"},{"summary":"b"}],"route":{"family":"x"}}`
	res, err := tool.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("add_intent Failed: %v", err)
	}
	if !res.IsError {
		t.Fatal("Batch mode carrying top-level route should error")
	}
}

func TestOOBPollPersistsCorrelatedEvidenceAndContinuationBasis(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("oob continuation", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	planner := NewToolSet(ts, "planner")
	planner.SetTaskID(task.ID)
	created, failed := callIntent(t, planner, map[string]any{
		"summary": "Validate custom import entry points",
		"route": map[string]any{
			"entry":     "https://example.test/import",
			"family":    "ssrf",
			"component": "Custom Parser",
		},
	})
	if failed {
		t.Fatal(created)
	}
	intentID := parseCreatedIntentID(t, created)
	worker := NewToolSet(ts, "worker-1")
	worker.SetTaskID(task.ID)
	worker.SetOwnerNode(intentID)
	session := &fakeSession{url: "nonce.example.test"}
	session.interactions = []OOBInteraction{{
		Protocol: "dns",
		UniqueID: "probe-7",
		FullID:   "probe-7.nonce.example.test",
		Remote:   "192.0.2.10",
		Raw:      "A? probe-7.nonce.example.test",
	}}
	poll := worker.oobPoll(session)
	result, err := poll.Call(context.Background(), json.RawMessage(`{"wait":1}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("oob_poll Failed: %v %s", err, result.Flatten())
	}
	output := decode(t, result.Flatten())
	factID := int64(output["fact_id"].(float64))
	fact, err := ts.GetNode(factID)
	if err != nil || fact == nil || fact.Kind != db.KindFact {
		t.Fatalf("Callback evidence should persist as facts: %v %+v", err, fact)
	}
	var payload map[string]any
	if err := json.Unmarshal(fact.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["outcome"] != "progress" {
		t.Fatalf("事实结果Status错误: %v", payload)
	}
	if strings.Contains(string(fact.Payload), "private") || strings.Contains(string(fact.Payload), "session_key") {
		t.Fatalf("Out-of-band session secret leaked: %s", fact.Payload)
	}
	facts, err := ts.FactsYielded(intentID)
	if err != nil || len(facts) != 1 || facts[0] != factID {
		t.Fatalf("事实应关联到产生它的Intent: %v %v", facts, err)
	}
	continued, failed := callIntent(t, planner, map[string]any{
		"summary":    "Use callback facts to continue probing SSRF impact",
		"parent_ids": []int64{factID},
		"route": map[string]any{
			"entry":     "https://EXAMPLE.test/import",
			"family":    "SSRF",
			"component": "custom-parser",
		},
	})
	if failed {
		t.Fatalf("Follow-up probe with OOB new fact wrongly rejected: %s", continued)
	}
}
