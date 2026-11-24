package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// intentNode 构造渲染用的Intent节点（只填 renderIntentTask 消费的 ID/Payload）。
func intentNode(id int64, payload string) *db.Node {
	return &db.Node{ID: id, Payload: []byte(payload)}
}

// TestRenderIntentTaskTypeCard 锁带类型Intent的Assign务书：Intent原Text/Intent id 不变，
// 原Text之后追加目录标准卡——规范名、Verify物、Trigger heuristic、Stop-loss line、纪律齐全。
func TestRenderIntentTaskTypeCard(t *testing.T) {
	render := renderIntentTask(intentNode(42, `{"summary":"探测登录InterfaceInjection","asset_ids":[11,12],"vuln_type":"sqli"}`))
	for _, want := range []string{
		`{"summary":"探测登录InterfaceInjection","asset_ids":[11,12],"vuln_type":"sqli"}`,
		"Intent id: 42",
		"[Standard card for this class",
		"【本方向的Vulnerability Type】Injection-like",
		"【拿什么才算数（危害最小Verify物）】Note one real datum",
		"[Trigger heuristic] Parameter value echo or error mismatch",
		"【Stop-loss line】拿不出真实数据Verify物即不成立",
		"[Discipline]",
		"Must not report other types",
		"record_fact",
	} {
		if !strings.Contains(render, want) {
			t.Errorf("Task with type missing %q\n---\n%s", want, render)
		}
	}
}

// TestRenderIntentTaskNoType 锁纯侦察Intent（payload 无 vuln_type）：不加卡，
// 渲染结果与改造前一致。
func TestRenderIntentTaskNoType(t *testing.T) {
	payload := `{"summary":"枚举子域Interface","asset_ids":[7]}`
	render := renderIntentTask(intentNode(9, payload))
	if strings.Contains(render, "Class standard card") || strings.Contains(render, "[Trigger heuristic]") {
		t.Errorf("无类型Intent不应出现标准卡\n---\n%s", render)
	}
	if !strings.Contains(render, payload) || !strings.Contains(render, "Intent id: 9") {
		t.Errorf("无类型Intent的原Text/Intent id 渲染被破坏\n---\n%s", render)
	}
}

// TestRenderIntentTaskProofOverride 锁调用方 proof 优先：Intent payload 自带
// Verify物时用具体的，缺省才回退目录该条 Proof。
func TestRenderIntentTaskProofOverride(t *testing.T) {
	render := renderIntentTask(intentNode(3, `{"summary":"x","vuln_type":"SSRF","proof":"自定义Verify物-ABC"}`))
	if !strings.Contains(render, "【拿什么才算数（危害最小Verify物）】自定义Verify物-ABC") {
		t.Errorf("Payload proof not prioritized\n---\n%s", render)
	}
	if strings.Contains(render, "Service端发出 + 回显内网数据") {
		t.Errorf("When payload has proof, do not reuse directory default proof\n---\n%s", render)
	}
}

// TestRenderIntentTaskUnknownTypeKeepsOriginal 历史类型已从目录删除时保留Assign务原Text，不加卡。
func TestRenderIntentTaskUnknownTypeKeepsOriginal(t *testing.T) {
	payload := `{"summary":"历史Intent","vuln_type":"目录外新类型XYZ"}`
	render := renderIntentTask(intentNode(5, payload))
	if strings.Contains(render, "Class standard card") || !strings.Contains(render, payload) || !strings.Contains(render, "Intent id: 5") {
		t.Fatalf("Unknown历史类型应保留原Text且不加标准卡: %s", render)
	}
}

// TestRenderIntentTaskMalformedPayload 锁Invalid JSON：保持原Text渲染、不加卡、不报错。
func TestRenderIntentTaskMalformedPayload(t *testing.T) {
	render := renderIntentTask(intentNode(6, `{"summary":`))
	if strings.Contains(render, "Class standard card") {
		t.Errorf("Non-compliant payloads must not show standard card\n---\n%s", render)
	}
	if !strings.Contains(render, `{"summary":`) || !strings.Contains(render, "Intent id: 6") {
		t.Errorf("Original rendering of illegal payload is corrupted\n---\n%s", render)
	}
}

// TestIntentTypeCardFollowsCatalog 锁卡片Text案零硬编码：换一份热载目录，卡片
// 的类型名/Verify物/启发式/Stop-loss line随之变化（同一Intent类型Write法不变）。
func TestIntentTypeCardFollowsCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "src-acceptance.md")
	write := func(content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("Write temp standard file: %v", err)
		}
	}
	SrcAcceptancePath(path)
	defer SrcAcceptancePath("")

	write("~~~types\ncap: 3\ntype: Custom type A\ncollect: yes\nproof: Class AVerify物-111\nsignals: Class-A trigger-222\nstop: Class-A stop-loss-333\n~~~")
	render := renderIntentTask(intentNode(1, `{'summary':'x','vuln_type':'custom_type_alpha'}`))
	for _, want := range []string{"【本方向的Vulnerability Type】Custom type A", "Class AVerify物-111", "Class-A trigger-222", "Class-A stop-loss-333"} {
		if !strings.Contains(render, want) {
			t.Errorf("Card did not use hot-loaded directory content %q\n---\n%s", want, render)
		}
	}
	if strings.Contains(render, "Injection-like") {
		t.Errorf("Card contains embedded directory type, suspected hardcoded\n---\n%s", render)
	}

	// 同一进程内改Write热载Text件：下一次渲染即采用新目录（不缓存）。
	write("~~~types\ncap: 3\ntype: 自定义类型乙\ncollect: yes\nproof: Class BVerify物-444\nsignals: Class-B trigger-555\nstop: Class-B stop-loss-666\n~~~")
	render = renderIntentTask(intentNode(1, `{'summary':'x','vuln_type':'custom_type_beta'}`))
	for _, want := range []string{"【本方向的Vulnerability Type】自定义类型乙", "Class BVerify物-444", "Class-B trigger-555", "Class-B stop-loss-666"} {
		if !strings.Contains(render, want) {
			t.Errorf("Hot-reload card not applied %q\n---\n%s", want, render)
		}
	}
	if strings.Contains(render, "Custom type A") {
		t.Errorf("Hot-reload still renders old directory entry\n---\n%s", render)
	}
}
