package agent

import (
	"os"
	"strings"
	"testing"
)

// TestFindingGuidanceWithStandards 锁收取标准随 guidance Injection的骨架：Body
// 章节 + Text末Machine-readable directories（票 01 起类型归属与上限的唯一机器来源），且不再
// 携带旧版词表黑名单/Quarantine zone口径。
func TestFindingGuidanceWithStandards(t *testing.T) {
	g := findingGuidanceWithStandards("")
	for _, want := range []string{
		"SRC Vulnerability收取标准",
		"明确No charge类型",
		"危害最小Verify物",
		"Hard Gate",
		"Deduplication",
		"Whitelist exclusion",
		"Digging direction",
		"Classification discipline",
		"Re-test discipline",
		"Machine-readable directories",
		"~~~types",
		"cap: 3",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("Guidance missing collection criteria content: %q", want)
		}
	}
	// 类型Middle性Line为纪律（ADR-0004：类型词表绝不进代码常量）。
	if !strings.Contains(g, "Stop-loss line") || !strings.Contains(g, "Trigger heuristic") {
		t.Fatal("Guidance lacks type-neutral behavioral discipline (triggers heuristics/stop-loss lines)")
	}
	if !strings.Contains(g, "响应差异不是Vulnerability") {
		t.Fatal("Guidance lacks response-difference stop-loss discipline")
	}
	// 旧版上报期词表闸退场：guidance 不再描述「Block进Quarantine zone」。
	if strings.Contains(g, "Quarantine zone") {
		t.Fatal("guidance still contains legacy isolation zone terminology")
	}
	// 挖掘导向不把明确No charge的类型列为挖掘Target（SMS bombing/批量注册只在
	// 「明确No charge类型」「Whitelist exclusion」里出现，并指向 record_fact）。
	if strings.Contains(g, "SMS bombing, bulk registration") {
		t.Fatal("Guidance mining orientation still lists SMS bombing/bulk registration as mining targets")
	}
}

// TestSrcHighRiskHuntingTypeNeutral 锚定 ADR-0004「类型词表绝不进代码常量」：
// Go 内置导向常量瘦身为类型Middle性Line为纪律，类型优先级清单只活在热载Digging direction节。
func TestSrcHighRiskHuntingTypeNeutral(t *testing.T) {
	const c = srcHighRiskHunting
	for _, banned := range []string{"Injection-like", "SQL injection", "Deserialization", "SSRF", "Template injection", "File upload", "Privilege", "Business logic", "Authentication bypass", "Account takeover", "Horizontal privilege escalation"} {
		if strings.Contains(c, banned) {
			t.Fatalf("Direction constant still embeds type word %q (should migrate to hot-load mining direction node)", banned)
		}
	}
	for _, keep := range []string{"Trigger heuristic", "Stop-loss line", "响应差异不是Vulnerability", "Digging direction"} {
		if !strings.Contains(c, keep) {
			t.Fatalf("Discipline keyword lost in orientation constant %q", keep)
		}
	}
}

func TestSrcAcceptanceOverridePath(t *testing.T) {
	dir := t.TempDir()
	custom := "Custom platform charging standards (test coverage)"
	path := dir + "/src-acceptance.md"
	if err := os.WriteFile(path, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	SrcAcceptancePath(path)
	defer SrcAcceptancePath("")
	if got := srcAcceptance(); got != custom {
		t.Fatalf("Override not applied: got %q", got)
	}
	// 旧版自定义Body缺少目录块时，机器目录仍使用内嵌默认。
	if catalog := srcCatalog(); len(catalog.Entries) == 0 {
		t.Fatal("Standard file missing type directory block did not fallback to default directory")
	}
	// 不存在的路径 → 回退内嵌默认
	SrcAcceptancePath(dir + "/missing.md")
	if got := srcAcceptance(); !strings.Contains(got, "SRC Vulnerability收取标准") {
		t.Fatalf("Missing file didn't fallback to default: got %q", got)
	}
}
