package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 上报期类型归属（票 01：Intent锚定 / 明确No charge类型拒收 / 目录外Allow）的入口级
// Test。seam 与 finding_cap_test.go 相同：report_finding 工具入口 + internal/testdb
// 临时库隔离。

// typeAnchorToolSet 建Assign务并返回接好探索存储与 taskID 的上报工具集。
func typeAnchorToolSet(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("type anchor", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	return ts, d
}

// anchorIntent 建一条带类型锚定的Intent，返回Intent id。
func anchorIntent(t *testing.T, ts *ToolSet, vulnType string) int64 {
	t.Helper()
	payload := map[string]any{"summary": "Verify" + vulnType + "Existence and impact"}
	if vulnType != "" {
		payload["vuln_type"] = vulnType
	}
	id, err := ts.ts.AddIntent(payload, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// anchorReport 调用 report_finding，返回工具输出全Text；成功时同时返回落库Line。
func anchorReport(t *testing.T, ts *ToolSet, d *db.DB, body map[string]any) (string, *db.DBFinding) {
	t.Helper()
	if _, ok := body["severity"]; !ok {
		body["severity"] = "medium"
	}
	body["summary"] = "Verified type ownership output"
	body["description"] = "Functionality and root cause"
	body["impact"] = "Impact verified"
	body["remediation"] = "Remediation Advice"
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.HasPrefix(out, "finding recorded: ") {
		return out, nil
	}
	lines := strings.SplitN(out, "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("Successfully outputted missing JSON line: %s", out)
	}
	var recorded db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &recorded); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f == nil {
		t.Fatalf("Finding %d not persisted to database", recorded.FindingID)
	}
	return out, f
}

// TestReportFindingTypeAnchoredToIntent 规则①：Intent带 vuln_type 时，Empty
// vulnclass 取Intent类型；别名Write法折叠后与Intent一致即通过；不一致拒收并
// 引导补强/记录事实。
func TestReportFindingTypeAnchoredToIntent(t *testing.T) {
	ts, d := typeAnchorToolSet(t)
	intentID := anchorIntent(t, ts, "Injection-like")

	// Empty vulnclass → 取Intent类型。
	if got, f := anchorReport(t, ts, d, map[string]any{"intent_id": intentID}); f == nil || f.VulnClass != "Injection-like" {
		t.Fatalf("Empty vulnclass 未取Intent类型: %s", got)
	}
	// 别名Write法（SQLi → Injection-like）与Intent同桶 → 通过且落库为规范名。
	if got, f := anchorReport(t, ts, d, map[string]any{"intent_id": intentID, "vulnclass": "SQLi"}); f == nil || f.VulnClass != "Injection-like" {
		t.Fatalf("Alias syntax not folded to canonical name: %s", got)
	}
	// 与Intent不同桶 → 拒收，Text案含两个类型名与引导。
	got, f := anchorReport(t, ts, d, map[string]any{"intent_id": intentID, "vulnclass": "Privilege"})
	if f != nil {
		t.Fatalf("Mismatched type report not rejected: %s", got)
	}
	for _, want := range []string{"Type mismatch", "Injection-like", "Privilege", "Strengthen existing finding", "Note one real datum"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Rejection copy missing element %q: %s", want, got)
		}
	}
}

func TestReportFindingWorkerIntentCannotBeBypassed(t *testing.T) {
	ts, d := typeAnchorToolSet(t)
	intentID := anchorIntent(t, ts, "Injection-like")
	reconID := anchorIntent(t, ts, "")
	ts.SetOwnerNode(intentID)
	for _, body := range []map[string]any{
		{"vulnclass": "Privilege"},
		{"intent_id": reconID, "vulnclass": "Privilege"},
	} {
		if got, f := anchorReport(t, ts, d, body); f != nil {
			t.Fatalf("worker 绕过了当前Intent的类型约束: %s", got)
		}
	}
	if got, f := anchorReport(t, ts, d, map[string]any{}); f == nil || f.VulnClass != "Injection-like" {
		t.Fatalf("worker 省略 intent_id 未继承当前Intent类型: %s", got)
	}
}

// TestReportFindingUncollectedTypeRejected 规则②：collect: false 的明确No charge
// 类型（无论有无Intent锚定）一律拒收，并Cite目录里的 stop Text案。
func TestReportFindingUncollectedTypeRejected(t *testing.T) {
	ts, d := typeAnchorToolSet(t)

	// 无Intent：直接上报明确No charge类型。
	got, f := anchorReport(t, ts, d, map[string]any{"vulnclass": "SMS bombing and unthrottled code issuance"})
	if f != nil {
		t.Fatalf("明确No charge类型未被拒收: %s", got)
	}
	for _, want := range []string{"Outside SRC collection scope", "record_fact"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Rejection copy missing element %q: %s", want, got)
		}
	}
	// 别名Write法同样拒收（折叠后命Middle collect: false 条目）。
	if got, f := anchorReport(t, ts, d, map[string]any{"vulnclass": "仅凭Status码"}); f != nil {
		t.Fatalf("明确No charge类型的别名Write法未被拒收: %s", got)
	}
	// Intent锚定的No charge类型：即使与Intent一致也拒收（范围规则优先）。
	intentID := anchorIntent(t, ts, "Port指纹Version披露")
	if got, f := anchorReport(t, ts, d, map[string]any{"intent_id": intentID}); f != nil {
		t.Fatalf("Intent锚定的明确No charge类型未被拒收: %s", got)
	}
}

// TestReportFindingUnknownTypeAllowed 规则③：目录外的新Write法Allow（词表不堵死
// 新类型），落库保留原Write法、Status为 pending（不再产生 quarantined）。
func TestReportFindingUnknownTypeAllowed(t *testing.T) {
	ts, d := typeAnchorToolSet(t)
	got, f := anchorReport(t, ts, d, map[string]any{"vulnclass": "GraphQL abuse"})
	if f == nil {
		t.Fatalf("Out-of-directory type wrongly rejected: %s", got)
	}
	if f.VulnClass != "GraphQL abuse" {
		t.Fatalf("Out-of-directory type stored as %q, want original format", f.VulnClass)
	}
	if f.Status != db.FindingPending {
		t.Fatalf("新 finding Status = %q, want %q", f.Status, db.FindingPending)
	}
}

// TestReportFindingCanonicalTypeSharesCap 规范名落库后与Same-type limit闸协同：别名
// Write法归入同一桶，共占名额（First4 条折叠Write法触顶拒收）。
func TestReportFindingCanonicalTypeSharesCap(t *testing.T) {
	ts, d := typeAnchorToolSet(t)
	for i, vc := range []string{"SQL injection", "sqli", "sql_injection"} {
		if got, f := anchorReport(t, ts, d, map[string]any{"vulnclass": vc}); f == nil {
			t.Fatalf("Alias syntax for line %d wrongly rejected: %s", i+1, got)
		}
	}
	got, f := anchorReport(t, ts, d, map[string]any{"vulnclass": "SQLInjection"})
	if f != nil {
		t.Fatalf("Alias folding didn't share quota (4th folded form should cap): %s", got)
	}
	if !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Top-tier copy lacks guidance: %s", got)
	}
}
