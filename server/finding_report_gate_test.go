package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// compliantFindingReport 是十节骨架的合规样例。结构来自实测合规报告(finding 2):
// 必需章节TitleLine逐Word为 ## Vulnerability Name / ## Vulnerability Reproduction Steps (POC) / ## Vulnerability Impact / ## Remediation Advice,
// Test账号节按Prompt词规则(不依赖登录态)整节省略。
const compliantFindingReport = "# api.example.com 订单InterfacePrivilege escalation readVulnerability\n\n" +
	"## Vulnerability Name\napi.example.com 存在订单InterfacePrivilege致批量读取他人订单Vulnerability。\n\n" +
	"## Vulnerability Reproduction Steps (POC)\n**Step 1 — Unauthorized读取他人订单**\n\n" +
	"`http\nGET /api/orders?uid=1 HTTP/1.1\nHost: api.example.com\n`\n\n" +
	"Result: '{'code':0,'data':[{'order_id':9001}]}'\n\n" +
	"## Vulnerability Impact\n- 换 uid 可枚举读取Assign意用户订单(实测 uid=1/2 返回不同订单)。\n\n" +
	"## Remediation Advice\n1. 订单Interface补登录态与归属校验。\n"

// fiveSectionFindingReport 是旧五节结构的坏样例,来自实测坏报告(finding 3):
// 「一、VulnerabilityOverview/二、Impact与危害/三、复现步骤/四、Evidence PoC/五、Remediation Advice」,
// 四个必需章节全部缺失。
const fiveSectionFindingReport = "# 度小满支付帮助Middle心ContentInterfaceUnauthorized访问\n\n" +
	"## 一、VulnerabilityOverview\nOverviewBody。\n\n" +
	"## Impact and Risk\nImpact body.\n\n" +
	"## III. Reproduction Steps\nStep body.\n\n" +
	"## IV. Evidence / PoC Summary\nEvidence body.\n\n" +
	"## 五、Remediation Advice\n建议Body。\n"

func TestUpdateFindingReportRejectsMissingSkeleton(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	tools, _, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup()
	res := workflowCall(t, ctx, workflowTool(t, tools, "update_finding_report"),
		map[string]any{"finding_id": f.NodeID, "report": fiveSectionFindingReport}, true)
	for _, h := range []string{"## Vulnerability Name", "## Vulnerability Reproduction Steps (POC)", "## Vulnerability Impact", "## Remediation Advice"} {
		if !strings.Contains(res, h) {
			t.Fatalf("rejection should name missing heading %q: %s", h, res)
		}
	}
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Report != "" {
		t.Fatal("rejected report must not be persisted")
	}
}

func TestUpdateFindingReportAcceptsSkeletonReport(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	tools, _, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup()
	workflowCall(t, ctx, workflowTool(t, tools, "update_finding_report"),
		map[string]any{"finding_id": f.NodeID, "report": compliantFindingReport}, false)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Report != compliantFindingReport {
		t.Fatalf("compliant report not persisted verbatim: %q", finding.Report)
	}
}

func TestUpdateFindingReportRejectsInternalVocabulary(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	tools, _, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup()
	// 实测坏例(finding 4 首轮重Write):骨架齐全但Body点名内部工具与过程元数据。
	res := workflowCall(t, ctx, workflowTool(t, tools, "update_finding_report"),
		map[string]any{"finding_id": f.NodeID, "report": compliantFindingReport +
			"\nNote: get_finding_traffic returns empty bindings, version=0; reconstructed from worker#2's original request.\n"}, true)
	for _, p := range []string{"get_finding_traffic", "bindings", "worker#"} {
		if !strings.Contains(res, p) {
			t.Fatalf("rejection should name banned phrase %q: %s", p, res)
		}
	}
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Report != "" {
		t.Fatal("report with internal vocabulary must not be persisted")
	}
}

func TestUpdateFindingReportRejectsOverlongReport(t *testing.T) {
	_, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	tools, _, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup()
	var filler strings.Builder
	for i := 0; i < 350; i++ {
		filler.WriteString("\nPadding line")
	}
	res := workflowCall(t, ctx, workflowTool(t, tools, "update_finding_report"),
		map[string]any{"finding_id": f.NodeID, "report": compliantFindingReport + filler.String()}, true)
	if !strings.Contains(res, "Line") {
		t.Fatalf("overlong rejection should mention the line cap: %s", res)
	}
}

func TestReporterTriggerMessageSkeletonReminderMigration(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	triggers, err := pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}

	for _, tr := range triggers {
		if tr.OnToolCall && tr.ToolCallMessage == reporterToolCallMessage {
			tr.ToolCallMessage = reporterToolCallMessageV2 // 回拨成旧默认Text案
			if err := pg.UpdateTrigger(tr); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	// 一次性 flag 在Service器启动时已消费,按既有Migration test模式重置后Re-run。
	if err := pg.SetSetting("reporter_trigger_budget_discipline_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.upgradeReporterTriggerMessageV2()
	triggers, err = pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}
	migrated := false
	for _, tr := range triggers {
		if !tr.OnToolCall {
			continue
		}
		if tr.ToolCallMessage == reporterToolCallMessageV2 {
			t.Fatal("old default trigger message was not migrated")
		}
		if tr.ToolCallMessage == reporterToolCallMessage {
			migrated = true
		}
	}
	if !migrated {
		t.Fatal("skeleton-reminder trigger message not found after migration")
	}
}
