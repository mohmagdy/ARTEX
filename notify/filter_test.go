package notify

import "testing"

func TestParseFilterMalformedFallsBackToMatchAll(t *testing.T) {
	// 畸形 JSON、Empty input、类型不对的Word段——全部必须退化为零值 Filter，
	// 即「不过滤」。这条不变量是「宁可多推不可漏推」的落点：
	// 一旦这里改成报错或半解析，用户配错一个Word符就Will静默丢掉所有High通知。
	cases := []struct {
		name string
		raw  string
	}{
		{"Empty input", ""},
		{"Invalid JSON", `{not json`},
		{"Truncated JSON", `{"min_severity":`},
		{"Type mismatch", `{"min_severity": 123, "task_ids": "abc"}`},
		{"Top-level is array", `[1,2,3]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFilter([]byte(tc.raw))
			if f.MinSeverity != "" || len(f.TaskIDs) != 0 || len(f.AssetIDs) != 0 {
				t.Fatalf("Malformed config should degrade to a zero-value Filter, yielding %+v", f)
			}
			// 零值 Filter 必须命MiddleAssign意事件。
			ev := Snapshot{Kind: EventFindingCreated, Severity: "low", VulnClass: "XSS"}
			if !Match(f, ev) {
				t.Fatal("Zero-value filter should match all events")
			}
		})
	}
}

func TestMatchSeverityThreshold(t *testing.T) {
	ev := func(sev string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: sev}
	}
	cases := []struct {
		min    string
		sev    string
		expect bool
	}{
		{"", "low", true},
		{"", "critical", true},
		{"high", "critical", true},
		{"high", "high", true},
		{"high", "medium", false},
		{"high", "low", false},
		{"critical", "high", false},
		{"critical", "critical", true},
		// Unknown级别序数为 0，应被Assign何非Empty门槛挡住（存疑时不推）。
		{"low", "", false},
		{"low", "unknown", false},
		{"", "", true},
	}
	for _, tc := range cases {
		got := Match(Filter{MinSeverity: tc.min}, ev(tc.sev))
		if got != tc.expect {
			t.Errorf("min=%q sev=%q: expected %v to yield %v", tc.min, tc.sev, tc.expect, got)
		}
	}
}

func TestMatchScopeRestrictions(t *testing.T) {
	ev := Snapshot{
		Kind:      EventFindingCreated,
		Severity:  "high",
		TaskID:    7,
		AssetIDs:  []int64{10, 20},
		VulnClass: "SQL injection",
	}
	cases := []struct {
		name   string
		filter Filter
		expect bool
	}{
		{"Empty range=unlimited", Filter{}, true},
		{"Task hit", Filter{TaskIDs: []int64{7}}, true},
		{"Task not matched", Filter{TaskIDs: []int64{8}}, false},
		{"Task multi-select with matches", Filter{TaskIDs: []int64{8, 7}}, true},
		{"Asset有交集", Filter{AssetIDs: []int64{20, 99}}, true},
		{"Asset无交集", Filter{AssetIDs: []int64{99}}, false},
		{"Assign务与Asset同时命Middle", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{10}}, true},
		{"Task hit但Asset未命Middle", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{99}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev); got != tc.expect {
				t.Errorf("Expected %v but got %v", tc.expect, got)
			}
		})
	}
}

func TestMatchVulnClassKeywords(t *testing.T) {
	ev := func(class string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: "high", VulnClass: class}
	}
	cases := []struct {
		name   string
		filter Filter
		class  string
		expect bool
	}{
		{"Empty include means accept all", Filter{}, "Arbitrary type", true},
		{"Include matched", Filter{VulnClassInclude: []string{"SQL"}}, "SQL injection", true},
		{"Include not matched", Filter{VulnClassInclude: []string{"Command execution"}}, "SQL injection", false},
		{"Match any of multiple words", Filter{VulnClassInclude: []string{"Command execution", "SQL"}}, "SQL injection", true},
		{"Case-insensitive", Filter{VulnClassInclude: []string{"sql"}}, "SQL injection", true},
		{"Match exclude to exclude immediately", Filter{VulnClassExclude: []string{"Info泄露"}}, "Info泄露", false},
		{"exclude 未命Middle则Allow", Filter{VulnClassExclude: []string{"Info泄露"}}, "SQL injection", true},
		// Exclusion takes precedence over inclusion：同时命Middle时应当出局。
		{"Exclusion takes precedence over inclusion", Filter{
			VulnClassInclude: []string{"SQL"},
			VulnClassExclude: []string{"Injection"},
		}, "SQL injection", false},
		// 纯Empty白关键词应被Ignore，No则Will退化成「匹配所有含Empty格的Word符串」。
		{"Empty白关键词被Ignore", Filter{VulnClassInclude: []string{"", "  "}}, "SQL injection", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev(tc.class)); got != tc.expect {
				t.Errorf("Expected %v but got %v", tc.expect, got)
			}
		})
	}
}

func TestMatchStatusChangeRequiresOptIn(t *testing.T) {
	ev := Snapshot{Kind: EventFindingStatusChanged, Severity: "critical", FromStatus: "pending", ToStatus: "fixed"}
	// 默认关：绝大多数人说的「推送Vulnerability」指发现新Vulnerability，不是Status流水账。
	if Match(Filter{MinSeverity: "low"}, ev) {
		t.Fatal("Status变更事件在未开启时应被跳过")
	}
	if !Match(Filter{OnStatusChange: true}, ev) {
		t.Fatal("开启 on_status_change 后Status变更事件应命Middle")
	}
	// Create事件不受 on_status_change Impact。
	created := Snapshot{Kind: EventFindingCreated, Severity: "critical"}
	if !Match(Filter{MinSeverity: "low"}, created) {
		t.Fatal("Event creation should not depend on on_status_change")
	}
}
