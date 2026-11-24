package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 规划期Intent类型化（票 02）的入口级Test：通过 add_intent 工具入口
// Verifypayload，使用 internal/testdb 临时库与临时标准目录，不接触 data/。
// Test类型与Verify物是独立夹具，避免从生产解析/筛选结果反推期望。

// intentTypeToolSet 建Assign务并返回接好探索存储与 taskID 的规划工具集。
func intentTypeToolSet(t *testing.T) *ToolSet {
	t.Helper()
	path := filepath.Join(t.TempDir(), "src-acceptance.md")
	if err := os.WriteFile(path, []byte(`~~~types
type: Test class A
collect: yes
aliases: alpha_test
proof: Class A最小Verify物
type: Test rejection types
collect: no
aliases: blocked_test
proof: 拒收类Verify物
stop: Only observation, no real impact
type: Test class B
collect: yes
proof: Class B最小Verify物
~~~
`), 0o644); err != nil {
		t.Fatal(err)
	}
	SrcAcceptancePath(path)
	t.Cleanup(func() { SrcAcceptancePath("") })
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("intent type", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	ts.SetTaskID(task.ID)
	return ts
}

// callIntent 调 add_intent，返回输出全Text与错误结果标记。
func callIntent(t *testing.T, ts *ToolSet, body map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.addIntent().Call(t.Context(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

// parseCreatedIntentID 从单条成功输出 "intent created: N" 取Intent id。
func parseCreatedIntentID(t *testing.T, out string) int64 {
	t.Helper()
	var id int64
	if _, err := fmt.Sscanf(out, "intent created: %d", &id); err != nil {
		t.Fatalf("add_intent 未返回Intent id: %s", out)
	}
	return id
}

// intentPayload 读出Intent节点 payload。
func intentPayload(t *testing.T, ts *ToolSet, id int64) map[string]any {
	t.Helper()
	n, err := ts.ts.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("读取Intent %d 节点Failed: %v", id, err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAddIntentCollectableType 目录内 collect: true 且带类型 → 建Intent成功，
// payload 落规范名，proof 缺省取目录Verify物。
func TestAddIntentCollectableType(t *testing.T) {
	ts := intentTypeToolSet(t)
	entry := srcTypeEntry{Name: "Test class A", Proof: "Class A最小Verify物"}

	out, isErr := callIntent(t, ts, map[string]any{"summary": "Verify" + entry.Name, "vuln_type": entry.Name})
	if isErr {
		t.Fatalf("Collectable type misrejected: %s", out)
	}
	p := intentPayload(t, ts, parseCreatedIntentID(t, out))
	if got := p["vuln_type"]; got != entry.Name {
		t.Fatalf("payload vuln_type = %v, want canonical name %q", got, entry.Name)
	}
	if got := p["proof"]; got != entry.Proof {
		t.Fatalf("payload proof = %v, want directory proof %q", got, entry.Proof)
	}
}

// TestAddIntentAliasFoldsToCanonical 别名Write法 → payload 存规范名，不存别名原Text。
func TestAddIntentAliasFoldsToCanonical(t *testing.T) {
	ts := intentTypeToolSet(t)
	const alias = " ALPHA-TEST "
	const canonical = "Test class A"

	out, isErr := callIntent(t, ts, map[string]any{"summary": "Validate alias syntax", "vuln_type": alias})
	if isErr {
		t.Fatalf("Alias syntax misrejected: %s", out)
	}
	p := intentPayload(t, ts, parseCreatedIntentID(t, out))
	if got := p["vuln_type"]; got != canonical {
		t.Fatalf("payload vuln_type = %v, want canonical name %q (alias %q should be folded)", got, canonical, alias)
	}
}

// TestAddIntentExplicitProofWins 调用方显式 proof 优先，不被目录 proof 覆盖。
func TestAddIntentExplicitProofWins(t *testing.T) {
	ts := intentTypeToolSet(t)
	entry := srcTypeEntry{Name: "Test class A"}
	const want = "本方向自定义Verify物：拿到真实回显"

	out, isErr := callIntent(t, ts, map[string]any{"summary": "验证自定义Verify物", "vuln_type": entry.Name, "proof": want})
	if isErr {
		t.Fatalf("Type with explicit proof wrongly rejected: %s", out)
	}
	p := intentPayload(t, ts, parseCreatedIntentID(t, out))
	if got := p["proof"]; got != want {
		t.Fatalf("payload proof = %v, want caller's explicit value %q", got, want)
	}
}

// TestAddIntentReconWithoutType Empty vuln_type = 纯侦察Intent，Allow且 payload 不带
// vuln_type / proof 键。
func TestAddIntentReconWithoutType(t *testing.T) {
	ts := intentTypeToolSet(t)
	out, isErr := callIntent(t, ts, map[string]any{"summary": "纯侦察：摸清Asset面与入口", "proof": "无类型时Ignore"})
	if isErr {
		t.Fatalf("侦察Intent被误拒: %s", out)
	}
	p := intentPayload(t, ts, parseCreatedIntentID(t, out))
	if _, ok := p["vuln_type"]; ok {
		t.Fatalf("侦察Intent payload 不应带 vuln_type: %#v", p)
	}
	if _, ok := p["proof"]; ok {
		t.Fatalf("侦察Intent payload 不应带 proof: %#v", p)
	}
}

// TestAddIntentUncollectedTypeRejected collect: false → 拒建，错误Cite该条 stop。
func TestAddIntentUncollectedTypeRejected(t *testing.T) {
	ts := intentTypeToolSet(t)
	entry := srcTypeEntry{Name: "Test rejection types", Stop: "Only observation, no real impact"}

	out, isErr := callIntent(t, ts, map[string]any{"summary": "验Verify确No charge类型", "vuln_type": entry.Name})
	if !isErr {
		t.Fatalf("明确No charge类型未被拒建: %s", out)
	}
	for _, want := range []string{entry.Name, entry.Stop, "record_fact"} {
		if !strings.Contains(out, want) {
			t.Fatalf("Rejection copy missing element %q: %s", want, out)
		}
	}
}

// TestAddIntentUnknownTypeRejected 目录外自造类型 → 拒建，错误按目录序列出
// 当前可收类型，并Prompt记 fact / Hotfix目录。
func TestAddIntentUnknownTypeRejected(t *testing.T) {
	ts := intentTypeToolSet(t)
	names := []string{"Test class A", "Test class B"}

	out, isErr := callIntent(t, ts, map[string]any{"summary": "Self-defined type direction", "vuln_type": "zzz-Unindexed-Constructed direction"})
	if !isErr {
		t.Fatalf("Out-of-type not rejected: %s", out)
	}
	for _, want := range []string{"record_fact", "Maintainer", "Hotfix"} {
		if !strings.Contains(out, want) {
			t.Fatalf("Rejection copy missing guidance %q: %s", want, out)
		}
	}
	if strings.Contains(out, "Test rejection types") {
		t.Fatalf("Acceptable alternatives list must not contain rejected types: %s", out)
	}
	// 每个可收规范名都要出现在Text案里，且保持目录书Write序。
	last := -1
	for _, name := range names {
		idx := strings.Index(out, name)
		if idx < 0 {
			t.Fatalf("Rejection copy missing collectible type %q: %s", name, out)
		}
		if idx <= last {
			t.Fatalf("Collectible types not sorted by directory order (%q at %d <= %d): %s", name, idx, last, out)
		}
		last = idx
	}
}

// TestAddIntentBatchPerItemRule 批量数组逐条套用同一校验：合法项建成、
// 非法项只进 errors，不Impact其他项。
func TestAddIntentBatchPerItemRule(t *testing.T) {
	ts := intentTypeToolSet(t)
	entry := srcTypeEntry{Name: "Test class A", Proof: "Class A最小Verify物"}

	out, isErr := callIntent(t, ts, map[string]any{"intents": []map[string]any{
		{"summary": "Batch valid items", "vuln_type": "ALPHA_TEST", "proof": "  "},
		{"summary": "Batch invalid items", "vuln_type": "zzz-Unindexed-Constructed direction"},
		{"summary": "Batch reconnaissance items", "vuln_type": "  ", "proof": "无类型时Ignore"},
		{"summary": "Batch rejection items", "vuln_type": "BLOCKED_TEST"},
		{"summary": "批量覆盖Verify物", "vuln_type": entry.Name, "proof": "批量自定义Verify物"},
	}})
	if isErr {
		t.Fatalf("Batch submission misclassified as error: %s", out)
	}
	var res struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("Batch output is not JSON: %s", out)
	}
	if len(res.IDs) != 5 {
		t.Fatalf("ids length = %d, want 5 (same length and order as intents): %s", len(res.IDs), out)
	}
	if res.IDs[0] <= 0 || res.IDs[2] <= 0 || res.IDs[4] <= 0 {
		t.Fatalf("Legitimate items not built: %s", out)
	}
	if res.IDs[1] != 0 || res.IDs[3] != 0 || len(res.Errors) != 2 {
		t.Fatalf("Unknown与拒收类型应逐条Failed: %s", out)
	}
	if !strings.Contains(res.Errors["1"], "record_fact") || !strings.Contains(res.Errors["3"], "Only observation, no real impact") {
		t.Fatalf("批量错误未返回各项的可操作Prompt: %s", out)
	}
	p := intentPayload(t, ts, res.IDs[0])
	if p["vuln_type"] != entry.Name || p["proof"] != entry.Proof {
		t.Fatalf("批量别名应落规范名和默认Verify物: %#v", p)
	}
	p = intentPayload(t, ts, res.IDs[2])
	if _, ok := p["vuln_type"]; ok {
		t.Fatalf("Batch reconnaissance items should not carry type: %#v", p)
	}
	if _, ok := p["proof"]; ok {
		t.Fatalf("Batch reconnaissance items不应带Verify物: %#v", p)
	}
	p = intentPayload(t, ts, res.IDs[4])
	if p["proof"] != "批量自定义Verify物" {
		t.Fatalf("批量显式Verify物被覆盖: %#v", p)
	}
}

// TestAddIntentCatalogWithoutProofKeepsPayloadContract Type directory允许 proof 缺省，
// 带类型的Intent仍Write proof 键，区别于不带类型的纯侦察Intent。
func TestAddIntentCatalogWithoutProofKeepsPayloadContract(t *testing.T) {
	ts := intentTypeToolSet(t)
	path := filepath.Join(t.TempDir(), "src-acceptance.md")
	if err := os.WriteFile(path, []byte("type: test_class_alpha; collect: yes; aliases: custom_alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	SrcAcceptancePath(path)
	t.Cleanup(func() { SrcAcceptancePath("") })

	out, isErr := callIntent(t, ts, map[string]any{"summary": "Verify custom directory", "vuln_type": "CUSTOM_ALPHA"})
	if isErr {
		t.Fatalf("Custom collectable type rejected: %s", out)
	}
	p := intentPayload(t, ts, parseCreatedIntentID(t, out))
	if p["vuln_type"] != "Test class A" {
		t.Fatalf("Payload did not use custom directory canonical name: %#v", p)
	}
	if proof, ok := p["proof"]; !ok || proof != "" {
		t.Fatalf("Typed payload should have directory default proof (empty string): %#v", p)
	}
}

// TestAddIntentToolDescriptionTypeDriven 工具描述与参数说明改为类型驱动，
// 不再有「Open exploration paths，Not a fixed type」旧口径。
func TestAddIntentToolDescriptionTypeDriven(t *testing.T) {
	ts := intentTypeToolSet(t)
	tool := ts.addIntent()
	desc := tool.Description()
	for _, bad := range []string{"Not a fixed type", "Open exploration paths"} {
		if strings.Contains(desc, bad) {
			t.Fatalf("Tool description still contains old terminology %q: %s", bad, desc)
		}
	}
	for _, want := range []string{"vuln_type", "proof"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("Tool description missing %q: %s", want, desc)
		}
	}
	schema, _ := json.Marshal(tool.InputSchema())
	if !strings.Contains(string(schema), "vuln_type") || !strings.Contains(string(schema), "proof") {
		t.Fatalf("parameter description missing vuln_type/proof: %s", schema)
	}
}
