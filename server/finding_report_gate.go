package server

import (
	"fmt"
	"strings"
)

// findingReportRequiredHeadings 是 update_finding_report 入库硬校验的必需章节,
// 必须与 reporter 系统Prompt词(agent/promptcatalog.go ReporterDefaultPrompt)的十节
// 骨架保持一致。只列无条件必需的四节;Test账号节按Prompt词规则允许整节省略。
// 改这里时同步改 ReporterDefaultPrompt 与 update_finding_report 的工具描述。
var findingReportRequiredHeadings = []string{
	"## Vulnerability Name",
	"## Vulnerability Reproduction Steps (POC)",
	"## Vulnerability Impact",
	"## Remediation Advice",
}

// findingReportMaxLines 是报告的硬性Line数上限,防整段倾倒报Text/日志原Text。
// 注意实测合规报告约 140 Line,上限须留足余量,不是"Suggested Line Count"的翻倍即所得。
const findingReportMaxLines = 300

// findingReportBannedPhrases 是提交稿Body的内部词汇黑名单:报告是交付给外部的
// 正式Vulnerability报告,不得出现内部工具名、worker 名、系统Word段或过程元数据。命Middle即Reject
// 入库,错误消息要求改Write成面向读者的自然语言。只列不Will在正常技术叙述Middle出现的
// 内部专名,避免误杀正常词汇(如"Version"单独出现是正常的)。
var findingReportBannedPhrases = []string{
	// 内部 agent/工具专名
	"get_finding_traffic",
	"get_task_node_detail",
	"update_finding_report",
	"report_finding",
	"bind_finding_traffic",
	"traffic_search",
	"traffic_get",
	"worker#",
	"work#",
	// 过程元数据Word段(以带值/带冒号的形式出现才有意义,但直接禁词更稳)
	"bindings",
	"evidence_version",
	"report_evidence_version",
	"finding_node_id",
	"exploration_nodes",
}

// validateFindingReport 在 update_finding_report 入库前执Line交付物骨架校验:
// 缺必需章节、超Line数或Body含内部词汇的报告RejectWrite,让 agent 拿到错误后按Prompt词
// 骨架重Write。这是把 report_finding 的 SrcFindingBlocked 式硬闸延伸到最终交付物——
// 报告结构不依赖模型服从性,由系统保证。
func validateFindingReport(report string) error {
	if strings.Count(report, "\n")+1 > findingReportMaxLines {
		return fmt.Errorf("Report exceeds %d line limit; trim it: evidence details carried by associated traffic and key fragments, not dumping full request/response bodies; resubmit after correction.", findingReportMaxLines)
	}
	present := map[string]bool{}
	for _, line := range strings.Split(report, "\n") {
		present[strings.TrimSpace(line)] = true
	}
	var missing []string
	for _, h := range findingReportRequiredHeadings {
		if !present[h] {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("Report skeleton validation failed: missing required section %s. Report structure must strictly follow the ten-section skeleton from your system prompt (use these exact title lines, each on its own line), then resubmit with sections completed.", strings.Join(missing, "、"))
	}
	var banned []string
	for _, p := range findingReportBannedPhrases {
		if strings.Contains(report, p) {
			banned = append(banned, p)
		}
	}
	if len(banned) > 0 {
		return fmt.Errorf("Report body contains internal system terms %s. Report is delivered externally as a formal document and must not include internal tool names, worker names, or system fields: rewrite into natural reader-facing language (e.g., 'Unbound auto-collected traffic evidence; packet reconstruction based on original requests from execution records'), resubmit after correction.", strings.Join(banned, "、"))
	}
	return nil
}
