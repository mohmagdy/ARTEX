package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 发现页「导出」用的渲染:把一批 findings 表Line渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按severity level降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越Critical
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取Vulnerability可读Title:Name → Category → 「Unclassified」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Unclassified"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(Summary + 按severity level分组,
// 每条含Category/Status/assigned task/Evidence/详细报告)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Vulnerability Discovery Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Total Discovered**: %d\n\n", len(items))

	// Summary:各severity level计数。
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}

	b.WriteString("## Vulnerability Details\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **Category**: %s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **Parent task**: %s\n", desc)
		}
		fmt.Fprintf(&b, "- **Discovery Time**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			// 有详细报告时Evidence不再全Text倾倒(报告内已含 PoC 与EvidenceCite),只留指针,
			// 避免同一段报Text在导出里Duplicate出现。
			if e := strings.TrimSpace(f.Evidence); e != "" {
				fmt.Fprintf(&b, "**Evidence**: see detailed report and associated traffic evidence (full raw evidence stored in vuln record).\n\n")
			}
			b.WriteString("**Detailed Report:**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		} else {
			// 无报告时保留全TextEvidence,No则导出Will丢失全部 PoC Content。
			if e := strings.TrimSpace(f.Evidence); e != "" {
				fmt.Fprintf(&b, "**Evidence:**\n\n%s\n\n", e)
			}
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条Vulnerability为一份独立 Markdown(用于「一Vulnerability一Text件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Category**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity level**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Parent task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Discovered at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generation Time**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Overview\n\n%s\n\n", s)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		if e := strings.TrimSpace(f.Evidence); e != "" {
			b.WriteString("## Evidence\n\nSee detailed report and associated traffic evidence (complete raw evidence stored in vulnerability record).\n\n")
		}
		b.WriteString("## Detailed Report\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	} else {
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "## Evidence\n\n'''\n%s\n'''\n\n", e)
		}
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一Vulnerability一Text件」生成安全的 .md Text件名,形如
// `critical_SQL_injection_#123.md`。去掉路径分隔符与控制Word符,避免 zip 内Invalid path.。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别Chinese)。
// 不含大段 report/evidence 全Text,只放Summary类Word段;需要全Text用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "Name", "Category", "severity level", "Status", "assigned task", "discovered at", "Overview", "Traffic evidence count", "Traffic evidence ID"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

// findingTrafficMarkdown 渲染提交稿后的关联流量Evidence清单。导出物是交付物(ADR 0003):
// 不输出EvidenceVersion、Binding count、报告Pending update这类过程元数据,角色一律用Chinese名。
func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	if len(f.TrafficBindings) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Related traffic evidence")
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — '%s %s', status code %d\n", i+1, b.ID, roleLabel(b.Role), b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "[Request Payload](evidence/%d/%d/request.http) · [Response Payload](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
