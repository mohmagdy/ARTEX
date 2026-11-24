package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 导出物是交付物(ADR 0003):不含过程元数据,绑定角色只用Chinese名。
func TestExportOmitsProcessMetadata(t *testing.T) {
	f := &db.DBFinding{
		ID: 3, Name: "示例Vulnerability", Severity: "high", Status: "confirmed",
		Report:          "## Vulnerability Name\n…",
		Evidence:        "GET /demo",
		EvidenceVersion: 5, ReportEvidenceVersion: 3, // 曾经触发「Pending update」Prompt的漂移
		TrafficBindings: []db.FindingTrafficBinding{{
			ID: 7, Role: "proof", Note: "Privilege escalation read",
			Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://t.example.com/api/x", Status: 200},
		}},
	}
	for _, out := range []string{FindingsMarkdown([]*db.DBFinding{f}, time.Now()), SingleFindingMarkdown(f, time.Now())} {
		for _, banned := range []string{"EvidenceVersion", "Binding count", "Pending update"} {
			if strings.Contains(out, banned) {
				t.Fatalf("export contains process metadata %q:\n%s", banned, out)
			}
		}
		if !strings.Contains(out, "Verify") {
			t.Fatalf("binding role should render in Chinese:\n%s", out)
		}
		if strings.Contains(out, "proof") {
			t.Fatalf("binding role leaked the internal English name:\n%s", out)
		}
	}
}
