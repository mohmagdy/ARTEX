package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Same-type limit闸（票 02：触顶拒收与引导）的入口级Test。
// seam：report_finding 工具入口（模仿 finding_recorder_test.go 的直接
// ts.addFinding().Call 模式），internal/testdb 临时库隔离环境。

// capToolSet 建Assign务并返回接好 AssetStore/taskID 的上报工具集。
func capToolSet(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("cap gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	return ts, d
}

// capReport 上报一条黑名单之外的常规 finding，返回工具输出全Text。
func capReport(t *testing.T, ts *ToolSet, vulnclass string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"vulnclass": vulnclass, "severity": "medium", "summary": "Verified same-type output",
		"description": "Functionality and root cause", "impact": "Impact verified", "remediation": "Remediation Advice",
	})
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func TestReportFindingSameClassCap(t *testing.T) {
	ts, _ := capToolSet(t)
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for i := 0; i < 3; i++ {
		if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
			t.Fatalf("Duplicate finding #%d incorrectly rejected (default limit 3): %s", i+1, got)
		}
	}
	got := capReport(t, ts, "GraphQL abuse")
	if strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("Fourth similar finding not rejected after cap: %s", got)
	}
	for _, want := range []string{"Same-type limit", "Strengthen existing finding", "record_fact"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Rejected copy lacks guidance elements %q: %s", want, got)
		}
	}
	if notices != 3 || ts.writes.Findings != 3 {
		t.Fatalf("Rate-limited rejections must not count toward output or trigger notifications: notices=%d writes=%d", notices, ts.writes.Findings)
	}
}

func TestReportFindingCapAliasFolding(t *testing.T) {
	ts, _ := capToolSet(t)
	// 折叠表内同一桶的多种Write法（SQL injection / sqli / sql_injection → Injection-like）共占名额。
	for _, vc := range []string{"SQL injection", "sqli", "sql_injection"} {
		if got := capReport(t, ts, vc); !strings.HasPrefix(got, "finding recorded: ") {
			t.Fatalf("Alias syntax %q was incorrectly rejected: %s", vc, got)
		}
	}
	if got := capReport(t, ts, "SQLInjection"); !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Alias folding quota not applied (4th folding rule should cap and reject): %s", got)
	}
}

func TestReportFindingUncollectedTypeNotRecorded(t *testing.T) {
	ts, _ := capToolSet(t)
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	// 票 01：旧版「黑名单命Middle进Quarantine zone」退场，改为目录 collect: no 的明确No charge
	// 类型直接拒收（不落库、不占名额、不触发 reporter）。
	for i := 0; i < 3; i++ {
		got := capReport(t, ts, "clickjacking")
		if !strings.Contains(got, "Outside SRC collection scope") {
			t.Fatalf("First%d 条明确No charge类型未拒收: %s", i+1, got)
		}
	}
	if ts.writes.Findings != 0 || notices != 0 {
		t.Fatalf("Rejected reports should not be stored or notified: writes=%d notices=%d", ts.writes.Findings, notices)
	}
	// 同Assign务内可收类型照常上报，说明拒收未污染上限口径。
	if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("Collectable type misclassified: %s", got)
	}
}

func TestReportFindingCapExcludesInvalidStatus(t *testing.T) {
	ts, d := capToolSet(t)
	var ids []int64
	for i := 0; i < 3; i++ {
		got := capReport(t, ts, "GraphQL abuse")
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(got, "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, out.FindingID)
	}
	// 三条全部转入无效Status：false_positive / duplicate / ignored 不计入上限口径。
	for i, st := range []string{db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored} {
		if _, err := d.SetFindingStatus(ids[i], st); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
			t.Fatalf("无效Status应释放名额（First%d 条被误拒）: %s", i+1, got)
		}
	}
	if got := capReport(t, ts, "GraphQL abuse"); !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Re-triggered quota release without rejection: %s", got)
	}
}

func TestReportFindingCapMetaUnavailableNoGate(t *testing.T) {
	// AssetStore 缺席（nil）时无法交叉 findings 表Status：按节点存在宽松计数，
	// 同桶计数仍应触顶；绝不因 meta 不可用而Allow无限上报，也不误杀（口径与
	// findingTypeCounts 的回退方向一致：审查Remediate项 1）。
	ts, _ := capToolSet(t)
	ts.as = nil // 模拟 meta 交叉不可用
	for i := 0; i < 3; i++ {
		if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
			t.Fatalf("When meta unavailable, item %d wrongly rejected: %s", i+1, got)
		}
	}
	if got := capReport(t, ts, "GraphQL abuse"); !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Meta unavailable: bucket count should still cap at node existence: %s", got)
	}
}

func TestReportFindingCapIndependentClasses(t *testing.T) {
	ts, _ := capToolSet(t)
	for i := 0; i < 3; i++ {
		if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
			t.Fatalf("Entry %d wrongly rejected: %s", i+1, got)
		}
	}
	if got := capReport(t, ts, "GraphQL abuse"); !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Hit ceiling without rejection: %s", got)
	}
	// 不同类型各自计数、互不Impact：另一类照常可报。
	if got := capReport(t, ts, "Cache poisoning"); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("Different types were wrongly limited by same-type quota: %s", got)
	}
}

func TestReportFindingCapHotLoaded(t *testing.T) {
	// 上限值取自热载标准Text件的机器可查区：自定义 cap: 1 重启即生效语义
	// （srcAcceptance 每次现读，改Text件无需重编译）。
	dir := t.TempDir()
	path := filepath.Join(dir, "src-acceptance.md")
	custom := "Test collection standard\n\n~~~types\ncap: 1\n~~~\n"
	if err := os.WriteFile(path, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	SrcAcceptancePath(path)
	defer SrcAcceptancePath("")
	ts, _ := capToolSet(t)
	if got := capReport(t, ts, "GraphQL abuse"); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("Hotload upper limit 1, first line wrongly rejected: %s", got)
	}
	if got := capReport(t, ts, "GraphQL abuse"); !strings.Contains(got, "Same-type limit") {
		t.Fatalf("Hotload limit not applied (item 2 should be rejected): %s", got)
	}
}
