package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHuntingFocusGuidanceInjection 锁「Digging direction」节 + Text末「Machine-readable directories」
// 随收取标准同机制Injection guidance（票 01：目录块是类型归属与上限的唯一机器来源）。
func TestHuntingFocusGuidanceInjection(t *testing.T) {
	g := findingGuidanceWithStandards("")
	for _, want := range []string{
		"Digging direction", "Receivability × Impact", "Normalize type name", "Trigger heuristic",
		"Injection-like", "Command execution and deserialization", "SSRF", "Authentication bypass and account takeover",
		"Stored XSS", "File upload getshell", "Business logic",
		"Privilege", "Same-type limit", "Alias folding", "Standalone bucket", "没有类型化Intent锚定时",
		"Machine-readable directories", "~~~types",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("Guidance missing collection criteria content: %q", want)
		}
	}
}

// TestSrcTypeCatalogDefaults 锁Machine-readable directories的默认值：8 个 collect: yes 类型
// 按书Write序在前、明确No charge类型在后，Same-type limit默认 3，每条都有Verify物、
// collect: no 条目都有止损Text案（上报被拒时Cite）。
func TestSrcTypeCatalogDefaults(t *testing.T) {
	c := srcCatalog()
	wantCollect := []string{
		"Injection-like", "Command execution and deserialization", "SSRF", "Authentication bypass and account takeover",
		"Stored XSS", "File upload getshell", "Business logic", "Privilege",
	}
	if c.Cap != 3 {
		t.Errorf("Same-category limit = %d, want 3", c.Cap)
	}
	if len(c.Entries) < len(wantCollect) {
		t.Fatalf("Directory entries %d, fewer than collectable types %d", len(c.Entries), len(wantCollect))
	}
	for i, want := range wantCollect {
		e := c.Entries[i]
		if e.Name != want {
			t.Errorf("Directory[%d].Name = %q, want %q", i, e.Name, want)
		}
		if !e.Collect {
			t.Errorf("Directory[%d] %q should be collect: yes", i, e.Name)
		}
	}
	for i, e := range c.Entries {
		if e.Proof == "" {
			t.Errorf("目录[%d] %q 缺少 proof（危害最小Verify物）", i, e.Name)
		}
		if i >= len(wantCollect) && e.Collect {
			t.Errorf("Directory[%d] %q should be collect: no (placed after collectable types)", i, e.Name)
		}
		if !e.Collect && e.Stop == "" {
			t.Errorf("Directory [%d] %q missing stop rejection copy", i, e.Name)
		}
	}
	// 派生视图与目录同源：Types 覆盖全部条目、Fold 非Empty、Cap 同步。
	f := srcHunting()
	if len(f.Types) != len(c.Entries) {
		t.Errorf("Derived Types length = %d, want %d", len(f.Types), len(c.Entries))
	}
	if len(f.Fold) == 0 {
		t.Fatal("Derived Fold is empty")
	}
	if f.Cap != c.Cap {
		t.Errorf("derived Cap = %d, want %d", f.Cap, c.Cap)
	}
	// 明确No charge的类型必须可被 lookup 命Middle且 Collect=false（上报期拒收依据）。
	for _, name := range []string{"SMS bombing and unthrottled code issuance", "仅凭Status码报错响应差异", "理论 IDOR 无数据Verify"} {
		e, ok := c.lookup(name)
		if !ok || e.Collect {
			t.Errorf("lookup(%q) = %+v, %v; want hit and collect: no", name, e, ok)
		}
	}
}

// TestSrcFoldVulnClass 锁折叠Line为（票 01 验收项）：
//   - 折叠表覆盖的常见Write法（含票面示例 sql_injection / SQL injection / SQLi）折叠到同一规范桶；
//   - 规范名自身Write法也命Middle本桶；
//   - 表未覆盖的新Write法以归一形Standalone bucket、照常计数、Never reject；
//   - 未覆盖Write法的大小Write/Empty白/连Word符变体归入同一自成桶（不碎片化计数）。
func TestSrcFoldVulnClass(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		// Injection-like：票面示例三Write法同桶。
		{"sql_injection", "Injection-like"},
		{"SQL injection", "Injection-like"},
		{"SQLi", "Injection-like"},
		{"SQL-INJECTION", "Injection-like"},
		{"Injection-like", "Injection-like"},
		{"ssti", "Injection-like"},
		{"Template injection", "Injection-like"},
		// Command execution and deserialization。
		{"rce", "Command execution and deserialization"},
		{"RCE", "Command execution and deserialization"},
		{"Deserialization", "Command execution and deserialization"},
		{"command_injection", "Command execution and deserialization"},
		{"Command execution", "Command execution and deserialization"},
		// SSRF。
		{"ssrf", "SSRF"},
		{"SSRF", "SSRF"},
		{"Service端请求伪造", "SSRF"},
		// Authentication bypass and account takeover。
		{"auth_bypass", "Authentication bypass and account takeover"},
		{"Authentication bypass", "Authentication bypass and account takeover"},
		{"account_takeover", "Authentication bypass and account takeover"},
		// Stored XSS。
		{"stored_xss", "Stored XSS"},
		{"Stored XSS", "Stored XSS"},
		{"Stored XSS", "Stored XSS"},
		{"Stored XSS", "Stored XSS"},
		// File upload getshell。
		{"file_upload", "File upload getshell"},
		{"File upload", "File upload getshell"},
		{"webshell", "File upload getshell"},
		// Business logic。
		{"business_logic", "Business logic"},
		{"逻辑Vulnerability", "Business logic"},
		// Privilege（合法方向，独立规范桶）。
		{"idor", "Privilege"},
		{"IDOR", "Privilege"},
		{"Horizontal privilege escalation", "Privilege"},
		{"Vertical privilege escalation", "Privilege"},
		{"unauth", "Privilege"},
		{"Unauthorized", "Privilege"},
		// 明确No charge类型也折叠到规范桶（上报期据此拒收）。
		{"SMS bombing", "SMS bombing and unthrottled code issuance"},
		{"sms_bombing", "SMS bombing and unthrottled code issuance"},
		{"仅凭Status码", "仅凭Status码报错响应差异"},
		{"Theoretical IDOR", "理论 IDOR 无数据Verify"},
		// 表未覆盖的新Write法：以归一形Standalone bucket，不拒收。
		{"GraphQL abuse", "GraphQL abuse"},
		{"graphql_abuse", "graphqlabuse"},
		{"GraphQL-Abuse", "graphqlabuse"},
		{"GraphQL Abuse", "graphqlabuse"},
	}
	for _, c := range cases {
		if got := srcFoldVulnClass(c.in); got != c.want {
			t.Errorf("srcFoldVulnClass(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Empty串归一后仍为Empty，不误挂Assign何桶。
	if got := srcFoldVulnClass("   "); got != "" {
		t.Errorf("srcFoldVulnClass(empty string) = %q, want empty string", got)
	}
	// 导出入口（票 05）：供 server 呈现层把原始Write法折叠到规范桶。导出与内部
	// 同一来源,断言两个代表Write法与未覆盖Write法,防将来导出口径漂移。
	if got := SrcFoldVulnClass("sql_injection"); got != "Injection-like" {
		t.Errorf("SrcFoldVulnClass(sql_injection) = %q, want injection class", got)
	}
	if got := SrcFoldVulnClass("GraphQL abuse"); got != "GraphQL abuse" {
		t.Errorf("SrcFoldVulnClass (uncovered style) = %q, want normalized form as its own bucket", got)
	}
}

// TestSrcHuntingOverrideAndHotReload 锁热载与容错（票 01 验收：目录块改动后
// Restart applies immediately；自定义平台口径无机器可查区时目录回退内嵌默认、Body保持，
// 一切Write法Standalone bucket，Never reject）。
func TestSrcHuntingOverrideAndHotReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "src-acceptance.md")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	SrcAcceptancePath(path)
	defer SrcAcceptancePath("")

	// 自定义机器可查区：cap 与词表都按Text件走。
	write("自定义标准Body\n\n~~~types\ncap: 5\ntype: Class A\ncollect: yes\naliases: foo bar\nproof: Verify甲\nsignals: 信号甲\nstop: 止损甲\n\ntype: Class B\ncollect: no\naliases: baz\nproof: Verify乙\nsignals: 信号乙\nstop: Stop-loss B\n~~~\n")
	c := srcCatalog()
	if c.Cap != 5 {
		t.Errorf("Custom cap = %d, want 5", c.Cap)
	}
	if len(c.Entries) != 2 {
		t.Fatalf("Custom directory entry = %d, want 2", len(c.Entries))
	}
	if c.Entries[0].Name != "Class A" || !c.Entries[0].Collect {
		t.Errorf("Item[0] = %+v, want class A/collect: yes", c.Entries[0])
	}
	if c.Entries[1].Name != "Class B" || c.Entries[1].Collect {
		t.Errorf("Entry[1] = %+v, want class B/collect: no", c.Entries[1])
	}
	if c.Entries[1].Stop != "Stop-loss B" {
		t.Errorf("collect: no entry stop = %q, want stop-loss B", c.Entries[1].Stop)
	}
	if got := srcFoldVulnClass("BAR"); got != "Class A" {
		t.Errorf("Custom alias folding BAR = %q, want Class A", got)
	}
	if got := srcFoldVulnClass("FOO"); got != "Class A" {
		t.Errorf("Alias case-variant folding = %q, want Class A", got)
	}
	if got := srcFoldVulnClass("BAZ"); got != "Class B" {
		t.Errorf("collect: no alias folding BAZ = %q, want class B", got)
	}

	// Hotfix：改Text件后下一次调用即生效（比重启更宽松，重启天然满足）。
	write("Custom standard body")
	f := srcHunting()
	if f.Cap != 7 {
		t.Errorf("Hot-reload cap = %d, want 7", f.Cap)
	}
	if len(f.Types) != 2 || f.Types[0] != "Class A" || f.Types[1] != "Class C" {
		t.Errorf("Post-hotfix canonical name list = %v, want [Class A Class C]", f.Types)
	}

	// 无机器可查区的自定义标准：目录回退内嵌默认（词表与上限完整），自定义Body
	// 保持不变——手改Body不丢机器语义；目录未覆盖的Write法仍Standalone bucket、不拒收。
	write("Body only, no machine-readable section\n")
	c = srcCatalog()
	if c.Cap != srcHuntingCapDefault {
		t.Errorf("With no blocks, cap = %d, expected default %d", c.Cap, srcHuntingCapDefault)
	}
	if len(c.Entries) == 0 {
		t.Errorf("Should fallback to embedded default directory when no blocks; entry = 0")
	}
	if got := srcFoldVulnClass("sqli"); got != "Injection-like" {
		t.Errorf("After falling back to default directory, alias folding sqli = %q, want injection class", got)
	}
	if got := srcFoldVulnClass("Any new syntax"); got != "Any new syntax" {
		t.Errorf("Directory non-coverage folding = %q, want Standalone bucket", got)
	}

	// 容错：非法 cap、无冒号Line、Empty键Line、Empty type 名、Unknown键一律跳过，块整体仍
	// 可解析；多个合法 cap Line以最后为准（Hotfix口径语义）。
	write("~~~types")
	c = srcCatalog()
	if c.Cap != 2 {
		t.Errorf("容错后 cap = %d, want 2（非法LineIgnore、合法Line取最后）", c.Cap)
	}
	if len(c.Entries) != 1 || c.Entries[0].Name != "Class B" {
		t.Errorf("Fallback directory = %+v, want [Category B]", c.Entries)
	}
	if got := srcFoldVulnClass("Class B"); got != "Class B" {
		t.Errorf("No alias bucket self-notation should hit this bucket, got %q", got)
	}
	if got := srcFoldVulnClass("Other"); got != "Other" {
		t.Errorf("Fault-tolerant block did not cover write pattern = %q, expected self-contained bucket", got)
	}
}
