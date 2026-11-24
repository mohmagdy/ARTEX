package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 票 05：高价值挖掘整体验收。两条端到端编排断言，Others清单项由
// route_orchestration / route_continuation / route_admission / intent_type /
// finding_type_anchor / oob_* 与 server/mining_standards Test覆盖：
// - 无类型路线侦察 → Evidence充分后才允许可收类型正式验证；
//   类型缺失、collect: no 或目录外Unknown类型仍Reject正式验证。
// - OOB 回调只是Middle间Evidence：不自动产生 finding、RCE Conclusion或Critical度。
// 默认不连公共 Interactsh 或真实Target（fakeSession 替身）。

// acceptanceCatalog Write一份可编辑验收目录：Test class A可收、Test rejection types collect: no。
func acceptanceCatalog(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "src-acceptance.md")
	if err := os.WriteFile(path, []byte("~~~types\ntype: Test class A\ncollect: yes\naliases: alpha_test\nproof: Class A最小Verify物\ntype: Test rejection types\ncollect: no\naliases: blocked_test\nproof: 拒收类Verify物\nstop: Only observation, no real impact\n~~~\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SrcAcceptancePath(path)
	t.Cleanup(func() { SrcAcceptancePath("") })
}

func TestAcceptanceRouteReconToTypedVerificationGate(t *testing.T) {
	acceptanceCatalog(t)
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("acceptance typed gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	tools := NewToolSet(ts, "planner")
	tools.SetTaskID(task.ID)

	route := map[string]any{"entry": "https://example.test/import", "family": "deserialization", "component": "custom-parser"}

	// ① Unknown组件允许无类型路线侦察Intent（无 CVE/预设枚举要求）。
	out, failed := callIntent(t, tools, map[string]any{"summary": "Scout custom import entry points", "route": route})
	if failed {
		t.Fatalf("Untyped route reconnaissance should be allowed: %s", out)
	}
	reconID := parseCreatedIntentID(t, out)

	// ② OOB 回调事实落地后，带可收类型的正式验证Intent允许建立。
	fact, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": "DNS 回调Confirmed", "confidence": "observed",
		"evidence": "dns probe-1 from 198.51.100.9",
		"outcome":  "progress",
		"route":    route,
	}, 8, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(reconID, db.RelYields, fact); err != nil {
		t.Fatal(err)
	}
	route2 := map[string]any{"entry": route["entry"], "family": route["family"], "component": route["component"], "tested": []string{"dns-gadget"}}
	out, failed = callIntent(t, tools, map[string]any{
		"summary": "Formal verification of deserialization RCE vulnerability", "vuln_type": "Test class A", "proof": "Class A最小Verify物",
		"parent_ids": []int64{fact}, "route": route2,
	})
	if failed {
		t.Fatalf("Fully-evidenced collectable types should be allowed to finalize: %s", out)
	}
	// Intent确实建立，且 vuln_type/proof 按目录校验结果落库（而非仅"No error"）。
	typedID := parseCreatedIntentID(t, out)
	typedPayload := routeIntentPayload(t, ts, typedID)
	if typedPayload["vuln_type"] != "Test class A" || typedPayload["proof"] != "Class A最小Verify物" {
		t.Fatalf("可收类型正式验证Intent应带目录类型与Verify物落库: %v", typedPayload)
	}

	// ③ 目录校验不被路线绕开：collect: no、Unknown类型仍Reject。
	out, failed = callIntent(t, tools, map[string]any{"summary": "Verify rejection types", "vuln_type": "Test rejection types", "route": route2})
	if !failed {
		t.Fatalf("collect: no 类型不得因路线存在而Allow: %s", out)
	}
	if !strings.Contains(out, "Test rejection types") || !strings.Contains(out, "Real impact") {
		t.Fatalf("Rejection message must cite directory entry and its stop rule: %s", out)
	}
	out, failed = callIntent(t, tools, map[string]any{"summary": "验证Unknown类型", "vuln_type": "完全Unknown名型", "route": route2})
	if !failed {
		t.Fatalf("目录外Unknown类型不得进入正式验证: %s", out)
	}
}

func TestAcceptanceOOBCallbackDoesNotAutoFind(t *testing.T) {
	acceptanceCatalog(t)
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("acceptance no autofind", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	worker := NewToolSet(ts, "worker-1")
	worker.SetTaskID(task.ID)
	worker.SetAssetStore(d.Assets(), d.Companies())
	intentID, err := ts.AddIntent(map[string]any{"summary": "Verify deserialization entry", "route": map[string]any{"entry": "https://example.test/import", "family": "deserialization"}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	worker.SetOwnerNode(intentID)

	// 匹配回调：只落 progress 事实。
	fs := &fakeSession{url: "nonce.example.test"}
	fs.interactions = []OOBInteraction{{Protocol: "dns", UniqueID: "probe-1", FullID: "probe-1.nonce.example.test", Remote: "198.51.100.9"}}
	res, err := worker.oobPoll(fs).Call(t.Context(), json.RawMessage(`{"wait":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("oob_poll Failed: %v %s", err, res.Flatten())
	}
	factID := int64(decode(t, res.Flatten())["fact_id"].(float64))
	fact, err := ts.GetNode(factID)
	if err != nil || fact == nil || fact.Kind != db.KindFact {
		t.Fatalf("Callbacks should represent facts, not findings: %v %+v", err, fact)
	}
	var p map[string]any
	if err := json.Unmarshal(fact.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["outcome"] != "progress" {
		t.Fatalf("Callback outcome must be progress, never claim RCE/harm: %v", p)
	}
	for _, key := range []string{"severity", "rce", "exploit_success"} {
		if _, ok := p[key]; ok {
			t.Fatalf("Callback facts must not carry %q: %v", key, p)
		}
	}

	// 本Assign务下不得出现Assign何 finding Line——完整Vulnerability仍需危害与复现Evidence。
	findings, _, err := d.ListFindingsPage(db.FindingFilter{TaskID: fmt.Sprintf("%d", task.ID)}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("OOB callbacks must not auto-generate findings; got %d lines", len(findings))
	}
}
