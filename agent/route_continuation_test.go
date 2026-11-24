package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestRouteRejectsRewordedExecutionWithoutEvidence(t *testing.T) {
	tools := intentTypeToolSet(t)
	first, failed := callIntent(t, tools, map[string]any{
		"summary": "Inspect custom import entry points",
		"route":   map[string]any{"entry": "https://example.test/import?url=one", "family": "SSRF", "component": "Custom Parser"},
	})
	if failed {
		t.Fatal(first)
	}
	id := parseCreatedIntentID(t, first)
	if err := tools.ts.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	restored := NewToolSet(tools.ts, "planner")
	output, failed := callIntent(t, restored, map[string]any{
		"summary": "换一种 payload Retry",
		"route":   map[string]any{"entry": "https://EXAMPLE.test:443/import?url=two", "family": "ssrf", "component": "custom-parser", "hypothesis": "New phrasing"},
	})
	if !failed {
		t.Fatalf("无新增Evidence的换词Retry应Reject：%s", output)
	}
	result, err := restored.graphOverview().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("Resume后态势读取Failed：%v %s", err, result.Flatten())
	}
}

func TestRouteBudgetCountsContinuationAndMatchesNormalizedIdentity(t *testing.T) {
	tools := intentTypeToolSet(t)
	for i := 0; i < 6; i++ {
		current := map[string]any{
			"entry":     "https://example.test/import?url=one",
			"family":    "ssrf",
			"component": "Custom Parser",
			"tested":    []string{"variant-" + string(rune('1'+i))},
		}
		output, failed := callIntent(t, tools, map[string]any{
			"summary": "First" + string(rune('一'+i)) + "Second verification",
			"route":   current,
		})
		if failed {
			t.Fatalf("Execution #%d incorrectly rejected: %s", i+1, output)
		}
		id := parseCreatedIntentID(t, output)
		if err := tools.ts.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	output, failed := callIntent(t, tools, map[string]any{
		"summary": "Seventh word swap",
		"route": map[string]any{
			"entry":     "https://EXAMPLE.test:443/import?url=two",
			"family":    "SSRF",
			"component": "custom-parser",
			"tested":    []string{"variant-7"},
		},
	})
	if !failed || !strings.Contains(output, "6/6") {
		t.Fatalf("The seventh attempt with a new variant must still be caught by the default six-try budget: %s", output)
	}
}

func TestRouteStopsOnEstablishedImpactAndUsesConfiguredCap(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/upload",
		"family":    "file_upload",
		"component": "custom uploader",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "Verify upload chain", "route": route})
	if failed {
		t.Fatal(output)
	}
	firstID := parseCreatedIntentID(t, output)
	payload := map[string]any{
		"summary":    "Upload chain established impact",
		"confidence": "observed",
		"route": map[string]any{
			"entry":     "https://example.test/upload",
			"family":    "file_upload",
			"component": "custom uploader",
			"outcome":   "impact",
			"reason":    "Webshell",
		},
	}
	raw, _ := json.Marshal(payload)
	result, err := tools.recordFact().Call(t.Context(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("记录ImpactFailed：%v %s", err, result.Flatten())
	}
	if err := tools.ts.SetIntentState(firstID, "done"); err != nil {
		t.Fatal(err)
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary": "Try swapping payload",
		"route": map[string]any{
			"entry":     "https://example.test/upload",
			"family":    "file_upload",
			"component": "custom uploader",
			"next_step": "Another bypass",
		},
	})
	if !failed || !strings.Contains(output, "Stop confirmed") {
		t.Fatalf("Should stop early after vulnerability confirmed: %s", output)
	}

	oldCap := RouteCapOverride
	SetRouteCapResolver(func() int { return 2 })
	t.Cleanup(func() { RouteCapOverride = oldCap })
	tools = intentTypeToolSet(t)
	for i := 0; i < 2; i++ {
		current := map[string]any{"entry": "https://example.test/api", "family": "sqli", "parameter": "id", "tested": []string{"v" + string(rune('1'+i))}}
		output, failed = callIntent(t, tools, map[string]any{"summary": "SQL injection validation" + string(rune('1'+i)), "route": current})
		if failed {
			t.Fatalf("Line %d within config scope should be allowed: %s", i+1, output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary": "Third attempt",
		"route":   map[string]any{"entry": "https://example.test/api", "family": "sqli", "parameter": "id", "tested": []string{"v3"}},
	})
	if !failed {
		t.Fatalf("自定义上限 2 应RejectThird attempt：%s", output)
	}
}

func TestRouteCapFromIntentPersistsAcrossAttempts(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "ssrf",
		"component": "custom-parser",
	}
	output, failed := callIntent(t, tools, map[string]any{
		"summary":   "Custom route budget",
		"route":     route,
		"route_cap": 3,
	})
	if failed {
		t.Fatal(output)
	}
	if p := intentPayload(t, tools, parseCreatedIntentID(t, output)); p["route_cap"] != float64(3) {
		t.Fatalf("route_cap not persisted: %#v", p["route_cap"])
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		current := map[string]any{
			"entry":     "https://example.test/import",
			"family":    "ssrf",
			"component": "custom-parser",
			"tested":    []string{"variant-" + string(rune('a'+i))},
		}
		output, failed = callIntent(t, tools, map[string]any{"summary": "Continue custom route", "route": current})
		if failed {
			t.Fatalf("Line %d should fall within custom budget: %s", i+1, output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary": "Third attempt without budget",
		"route": map[string]any{
			"entry":     "https://example.test/import",
			"family":    "ssrf",
			"component": "custom-parser",
			"tested":    []string{"variant-c"},
		},
	})
	if !failed || !strings.Contains(output, "3/3") {
		t.Fatalf("Intent上设置的 route_cap 应持续生效：%s", output)
	}
}

func TestRouteStopsOnPrerequisiteDisprovedAndVariantsExhausted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outcome  string
		wantText string
	}{
		{name: "prerequisite_disproved", outcome: "prerequisite_disproved", wantText: "Stop confirmed"},
		{name: "variants_exhausted", outcome: "variants_exhausted", wantText: "Stop confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := intentTypeToolSet(t)
			route := map[string]any{
				"entry":     "https://example.test/upload",
				"family":    "file_upload",
				"component": "custom uploader",
			}
			output, failed := callIntent(t, tools, map[string]any{"summary": "Verify upload chain", "route": route})
			if failed {
				t.Fatal(output)
			}
			intentID := parseCreatedIntentID(t, output)
			payload := map[string]any{
				"summary":    "Route conclusion" + tc.outcome,
				"confidence": "observed",
				"intent_id":  intentID,
				"route": map[string]any{
					"entry":     "https://example.test/upload",
					"family":    "file_upload",
					"component": "custom uploader",
					"outcome":   tc.outcome,
					"reason":    "Verification conclusion",
				},
			}
			raw, _ := json.Marshal(payload)
			result, err := tools.recordFact().Call(t.Context(), raw, nil)
			if err != nil || result.IsError {
				t.Fatalf("记录路线ConclusionFailed：%v %s", err, result.Flatten())
			}
			state := tools.routeStates()[routeIdentity("https://example.test/upload", "file_upload", "custom uploader", "")]
			if state == nil || !state.Stopped {
				t.Fatalf("路线停止Status未从事实Resume: %+v", state)
			}
			if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
				t.Fatal(err)
			}
			output, failed = callIntent(t, tools, map[string]any{
				"summary": "Try again",
				"route":   route,
			})
			if !failed || !strings.Contains(output, tc.wantText) {
				t.Fatalf("%s should stop further probing after: %s", tc.outcome, output)
			}
		})
	}
}

func TestRouteGlobalControlStopsContinuation(t *testing.T) {
	t.Run("paused", func(t *testing.T) {
		tools := intentTypeToolSet(t)
		route := map[string]any{"entry": "https://example.test/api", "family": "sqli", "parameter": "id"}
		output, failed := callIntent(t, tools, map[string]any{"summary": "Pre-pause route", "route": route})
		if failed {
			t.Fatal(output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
		taskID, err := tools.ts.TaskID()
		if err != nil || taskID <= 0 {
			t.Fatalf("读取Assign务Failed: %v", err)
		}
		if err := tools.ts.DB().SetPaused(taskID, true); err != nil {
			t.Fatal(err)
		}
		output, failed = callIntent(t, tools, map[string]any{"summary": "Post-pause probe", "route": route})
		if !failed || !strings.Contains(output, "Assign务Paused") {
			t.Fatalf("Paused task should stop route continuation: %s", output)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		tools := intentTypeToolSet(t)
		route := map[string]any{"entry": "https://example.test/api", "family": "sqli", "parameter": "id"}
		output, failed := callIntent(t, tools, map[string]any{"summary": "Pre-cutoff route", "route": route})
		if failed {
			t.Fatal(output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
		taskID, err := tools.ts.TaskID()
		if err != nil || taskID <= 0 {
			t.Fatalf("读取Assign务Failed: %v", err)
		}
		past := time.Now().Add(-time.Minute).UTC().Format("2006-01-02 15:04:05.000000+00:00")
		if _, err := tools.ts.DB().Exec(`UPDATE tasks SET deadline_at=$2 WHERE id=$1`, taskID, past); err != nil {
			t.Fatal(err)
		}
		output, failed = callIntent(t, tools, map[string]any{"summary": "Post-cutoff probe", "route": route})
		if !failed || !strings.Contains(output, "Deadline") {
			t.Fatalf("Expired task should stop route continuation: %s", output)
		}
	})
}

func TestRouteContinuesAfterOOBEvidenceAndStopsOnThreeInformationFreeRounds(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "ssrf",
		"component": "custom-parser",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "SSRF route reconnaissance", "route": route})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	worker := NewToolSet(tools.ts, "worker")
	worker.SetOwnerNode(intentID)
	worker.SetTaskID(tools.taskID)
	session := &fakeSession{url: "nonce.example.test"}
	session.interactions = []OOBInteraction{{Protocol: "dns", UniqueID: "probe-1", Remote: "198.51.100.9"}}
	pollResult, err := worker.oobPoll(session).Call(t.Context(), json.RawMessage(`{"wait":1}`), nil)
	if err != nil || pollResult.IsError {
		t.Fatalf("oob_poll Failed: %v %s", err, pollResult.Flatten())
	}
	oobFactID := int64(decode(t, pollResult.Flatten())["fact_id"].(float64))

	output, failed = callIntent(t, tools, map[string]any{
		"summary":    "Continue SSRF verification via callback",
		"parent_ids": []int64{oobFactID},
		"route":      route,
	})
	if failed {
		t.Fatalf("OOB new facts should allow one grounded continuation: %s", output)
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if err := tools.recordRouteRound(); err != nil {
			t.Fatal(err)
		}
	}
	output, failed = callIntent(t, tools, map[string]any{"summary": "第四轮没有新Info", "route": route})
	if !failed || !strings.Contains(output, "Consecutive 3 rounds") {
		t.Fatalf("三轮无Info应换方向：%s", output)
	}
}

func TestRouteInformationGainResetsInformationFreeRounds(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/graphql",
		"family":    "ssrf",
		"component": "custom-fetcher",
		"tested":    []string{"dns-probe"},
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "First round", "route": route})
	if failed {
		t.Fatal(output)
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := tools.recordRouteRound(); err != nil {
			t.Fatal(err)
		}
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary": "New interaction appears; follow-up probe",
		"route": map[string]any{
			"entry":     "https://example.test/graphql",
			"family":    "ssrf",
			"component": "custom-fetcher",
			"tested":    []string{"http-probe"},
			"outcome":   "progress",
		},
	})
	if failed {
		t.Fatalf("新 tested 变体应允许续探并重置无Info计数：%s", output)
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}
	if err := tools.recordRouteRound(); err != nil {
		t.Fatal(err)
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary": "Continue after new facts",
		"route": map[string]any{
			"entry":     "https://example.test/graphql",
			"family":    "ssrf",
			"component": "custom-fetcher",
			"tested":    []string{"gopher-probe"},
		},
	})
	if failed {
		t.Fatalf("新Info不应被旧的无Info轮次误伤：%s", output)
	}
}

func TestRouteInformationFreeAccumulatesWithEmptySignature(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":      "https://example.test/report",
		"family":     "ssti",
		"hypothesis": "Template engine will parse expressions",
		"next_step":  "Submit minimal expression",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "Initial route", "route": route})
	if failed {
		t.Fatal(output)
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < routeMaxInformationFree; i++ {
		if err := tools.recordRouteRound(); err != nil {
			t.Fatal(err)
		}
	}
	state := tools.routeStates()[routeIdentity("https://example.test/report", "ssti", "", "")]
	if state == nil || state.InformationFree < routeMaxInformationFree {
		t.Fatalf("只有假设/下一步的路线也必须累计三轮无Info: %+v", state)
	}
}

func TestRouteInformationFreeCountsPerRoute(t *testing.T) {
	tools := intentTypeToolSet(t)
	routeA := map[string]any{
		"entry":     "https://example.test/a",
		"family":    "ssrf",
		"component": "custom-fetcher",
		"tested":    []string{"a1"},
	}
	routeB := map[string]any{
		"entry":     "https://example.test/b",
		"family":    "ssrf",
		"component": "custom-fetcher",
		"tested":    []string{"b1"},
	}
	for _, route := range []map[string]any{routeA, routeB} {
		output, failed := callIntent(t, tools, map[string]any{"summary": "Initial route", "route": route})
		if failed {
			t.Fatal(output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
	}
	if err := tools.recordRouteRound(); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"b2", "b3"} {
		output, failed := callIntent(t, tools, map[string]any{
			"summary": "Route B new variant" + variant,
			"route":   map[string]any{"entry": "https://example.test/b", "family": "ssrf", "component": "custom-fetcher", "tested": []string{variant}},
		})
		if failed {
			t.Fatal(output)
		}
		if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
			t.Fatal(err)
		}
		if err := tools.recordRouteRound(); err != nil {
			t.Fatal(err)
		}
	}
	states := tools.routeStates()
	idA := routeIdentity("https://example.test/a", "ssrf", "custom-fetcher", "")
	idB := routeIdentity("https://example.test/b", "ssrf", "custom-fetcher", "")
	if states[idA] == nil || states[idB] == nil {
		t.Fatalf("路线Status未Resume: %+v", states)
	}
	// 三轮快照里 A 一直未变，累计 3；B 每轮都有新 tested 变体，最后一次
	// 快照虽然与当前相同，但前两轮不同，所以只累计 1。
	if states[idA].InformationFree != 3 {
		t.Fatalf("未变化的路线 A 应独立累计无Info轮次，got %d", states[idA].InformationFree)
	}
	if states[idB].InformationFree != 1 {
		t.Fatalf("持续新增 tested 变体的路线 B 不应累计无Info，got %d", states[idB].InformationFree)
	}
}

func TestRouteInformationIgnoresNonInformativeOOBOutcomes(t *testing.T) {
	for _, outcome := range []string{"no_interaction", "service_unavailable"} {
		if got := routeInformation(&Route{Tested: []string{"dns"}, Outcome: outcome}); got != "tested:dns" {
			t.Fatalf("OOB %s 不应计入路线Info增量，got %q", outcome, got)
		}
	}
	for _, outcome := range []string{"progress", "negative", "blocked"} {
		if got := routeInformation(&Route{Tested: []string{"dns"}, Outcome: outcome}); !strings.Contains(got, "outcome:"+outcome) {
			t.Fatalf("实质性结果 %s 应计入路线Info增量，got %q", outcome, got)
		}
	}
}

func TestRouteSubstantiveFactResetsInformationFree(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "ssrf",
		"component": "custom-fetcher",
		"tested":    []string{"dns-probe"},
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "First round", "route": route})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := tools.recordRouteRound(); err != nil {
			t.Fatal(err)
		}
	}
	state := tools.routeStates()[routeIdentity("https://example.test/import", "ssrf", "custom-fetcher", "")]
	if state == nil || state.InformationFree < routeMaxInformationFree {
		t.Fatalf("应已累计无Info轮次: %+v", state)
	}

	raw, _ := json.Marshal(map[string]any{
		"summary":    "Received new internal response fragment",
		"confidence": "observed",
		"intent_id":  intentID,
		"route": map[string]any{
			"entry":     "https://example.test/import",
			"family":    "ssrf",
			"component": "custom-fetcher",
			"tested":    []string{"dns-probe"},
			"outcome":   "progress",
			"reason":    "Response contains internal banner",
		},
	})
	result, err := tools.recordFact().Call(t.Context(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("记录进展事实Failed: %v %s", err, result.Flatten())
	}
	state = tools.routeStates()[routeIdentity("https://example.test/import", "ssrf", "custom-fetcher", "")]
	if state == nil || state.InformationFree >= routeMaxInformationFree {
		t.Fatalf("新增实质进展事实应重置无Info计数: %+v", state)
	}
}

func TestRouteContinuationAcceptsFindingAsParentEvidence(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/admin",
		"family":    "auth_bypass",
		"component": "custom session",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "Authentication bypass route", "route": route})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	findingID, err := tools.ts.AddNode(db.KindFinding, map[string]any{"summary": "Authentication bypassConfirmed", "evidence": "GET /admin -> private fixture", "vulnclass": "Test class A"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary":    "Continue probing same route with finding",
		"parent_ids": []int64{findingID},
		"route":      route,
	})
	if failed {
		t.Fatalf("finding should serve as continuation basis: %s", output)
	}
}

func TestRouteStopsWhenTargetTypeCapReached(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/orders",
		"family":    "idor",
		"component": "order-api",
	}
	output, failed := callIntent(t, tools, map[string]any{
		"summary":   "Privilege escalation route",
		"vuln_type": "Test class A",
		"route":     route,
	})
	if failed {
		t.Fatal(output)
	}
	if err := tools.ts.SetIntentState(parseCreatedIntentID(t, output), "done"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := tools.ts.RecordFinding(t.Context(), db.RecordFindingInput{
			TaskID:        tools.taskID,
			ExplorationID: tools.ts.ID(),
			VulnClass:     "Test class A",
			Severity:      db.SeverityMedium,
			Summary:       "Same-type quota consumed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	output, failed = callIntent(t, tools, map[string]any{
		"summary":   "Type at ceiling, probe next",
		"vuln_type": "Test class A",
		"route":     route,
	})
	if !failed || !strings.Contains(output, "Same-type limit") {
		t.Fatalf("Type upper limit should take priority over route follow-up: %s", output)
	}
}

func TestRouteRecoversFromExistingIntentFacts(t *testing.T) {
	tools := intentTypeToolSet(t)
	routeValue := map[string]any{
		"entry":         "https://example.test/import",
		"family":        "deserialization",
		"component":     "commons-collections 3.2",
		"parameter":     "payload",
		"prerequisites": []string{"gadget class on classpath"},
		"hypothesis":    "ysoserial chain reachable",
		"next_step":     "deliver chain and poll OOB",
		"tested":        []string{"dns gadget"},
		"remaining":     []string{"http gadget"},
	}
	intentID, err := tools.ts.AddIntent(map[string]any{
		"summary":   "既有路线Intent",
		"route":     routeValue,
		"route_cap": 4,
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	factID, err := tools.ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Existing route facts",
		"confidence": "observed",
		"outcome":    "progress",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tools.ts.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	restored := NewToolSet(tools.ts, "planner")
	restored.SetTaskID(tools.taskID)
	states := restored.routeStates()
	state := states[routeIdentity("https://example.test/import", "deserialization", "commons-collections 3.2", "payload")]
	if state == nil {
		t.Fatal("路线未从既有IntentResume")
	}
	if state.Intents != 1 || state.Cap != 4 || state.Hypothesis != "ysoserial chain reachable" || state.NextStep != "deliver chain and poll OOB" {
		t.Fatalf("Resume的路线Status不完整: %+v", state)
	}
	if len(state.Prerequisites) != 1 || len(state.Tested) != 1 || len(state.Remaining) != 1 {
		t.Fatalf("Restored route structured fields incomplete: %+v", state)
	}
}

func TestRouteRecoveryUsesNewestStateAndDropsTestedRemaining(t *testing.T) {
	tools := intentTypeToolSet(t)
	base := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "deserialization",
		"component": "custom-parser",
	}
	first := map[string]any{
		"entry":      base["entry"],
		"family":     base["family"],
		"component":  base["component"],
		"hypothesis": "Old hypothesis",
		"next_step":  "Legacy next step",
		"remaining":  []string{"dns gadget", "http gadget"},
		"tested":     []string{"dns gadget"},
	}
	id, err := tools.ts.AddIntent(map[string]any{"summary": "First draft", "route": first}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tools.ts.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	second := map[string]any{
		"entry":      base["entry"],
		"family":     base["family"],
		"component":  base["component"],
		"hypothesis": "New hypothesis",
		"next_step":  "New next step",
		"remaining":  []string{"http gadget"},
		"tested":     []string{"dns gadget", "second variant"},
	}
	output, failed := callIntent(t, tools, map[string]any{
		"summary": "Second draft",
		"route":   second,
	})
	if failed {
		t.Fatalf("第二条路线IntentFailed: %s", output)
	}
	state := tools.routeStates()[routeIdentity("https://example.test/import", "deserialization", "custom-parser", "")]
	if state == nil || state.Hypothesis != "New hypothesis" || state.NextStep != "New next step" {
		t.Fatalf("Resume应取最新Intent的假设/下一步: %+v", state)
	}
	remaining := state.RemainingHypotheses()
	if len(remaining) != 1 || remaining[0] != "http gadget" {
		t.Fatalf("Tested variants should not remain in remaining hypotheses: %+v", remaining)
	}
}

func TestRoutePartialFactInheritsParentAndStops(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/upload",
		"family":    "file_upload",
		"component": "custom-uploader",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "Upload chain", "route": route})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	raw, _ := json.Marshal(map[string]any{
		"summary":    "Upload chain confirmed command execution",
		"confidence": "observed",
		"intent_id":  intentID,
		"route":      map[string]any{"outcome": "impact"},
	})
	result, err := tools.recordFact().Call(t.Context(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("记录部分 route 事实Failed: %v %s", err, result.Flatten())
	}
	state := tools.routeStates()[routeIdentity("https://example.test/upload", "file_upload", "custom-uploader", "")]
	if state == nil || !state.Stopped || state.Outcome != "impact" {
		t.Fatalf("部分 route 事实应继承父IntentIdentity并停止路线: %+v", state)
	}
}

func TestRouteInferredStopDoesNotCloseRoute(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{"entry": "https://example.test/upload", "family": "file_upload", "component": "custom-uploader"}
	output, failed := callIntent(t, tools, map[string]any{"summary": "Upload chain", "route": route})
	if failed {
		t.Fatal(output)
	}
	raw, _ := json.Marshal(map[string]any{
		"summary":    "Probe only once; suspect precondition invalid",
		"confidence": "inferred",
		"intent_id":  parseCreatedIntentID(t, output),
		"route":      map[string]any{"outcome": "prerequisite_disproved"},
	})
	result, err := tools.recordFact().Call(t.Context(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("记录 inferred 事实Failed: %v %s", err, result.Flatten())
	}
	state := tools.routeStates()[routeIdentity("https://example.test/upload", "file_upload", "custom-uploader", "")]
	if state != nil && state.Stopped {
		t.Fatalf("Inferred conclusion must not hard-stop entire route: %+v", state)
	}
}

func TestContinueIntentCountsRerunsAgainstRouteBudget(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{
		"entry":     "https://example.test/import",
		"family":    "deserialization",
		"component": "custom-parser",
	}
	output, failed := callIntent(t, tools, map[string]any{"summary": "原Intent", "route": route})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	initialRun := intentID
	if _, err := tools.ts.AppendActivity(db.Activity{NodeID: &initialRun, Worker: "worker", Kind: "result", Summary: "initial run"}); err != nil {
		t.Fatal(err)
	}
	factID, err := tools.ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Initial callback",
		"evidence":   "DNS probe=A",
		"confidence": "observed",
		"outcome":    "progress",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	tools.SetContinueWork(func(intentID int64, msg string) error {
		runs++
		return nil
	})
	call := func(parent int64) (string, bool) {
		raw, _ := json.Marshal(map[string]any{
			"intent_id":  intentID,
			"message":    "Use new callback to continue",
			"parent_ids": []int64{parent},
			"route":      route,
		})
		res, err := tools.continueIntent().Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for i := 0; i < routeDefaultCap-1; i++ {
		if i > 0 {
			next, err := tools.ts.AddNode(db.KindFact, map[string]any{
				"summary":    "New callback observation" + string(rune('A'+i)),
				"evidence":   "DNS probe=" + string(rune('A'+i)),
				"confidence": "observed",
				"outcome":    "progress",
			}, 5, "confirmed", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			factID = next
		}
		out, failed := call(factID)
		if failed {
			t.Fatalf("%d-th continuation run must stay within budget: %s", i+1, out)
		}
		// Each rerun has finished; mark it done again so the next call is eligible.
		if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
			t.Fatal(err)
		}
	}
	last, err := tools.ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Sixth new callback observation",
		"confidence": "observed",
		"outcome":    "progress",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	out, failed := call(last)
	if !failed || !strings.Contains(out, "6/6") {
		t.Fatalf("原IntentContinue也必须在默认六次上限处停止：%s", out)
	}
	if runs != routeDefaultCap-1 {
		t.Fatalf("No further continuation runs allowed after limit reached, got %d", runs)
	}
}

func TestContinueIntentRequiresFreshBasis(t *testing.T) {
	tools := intentTypeToolSet(t)
	route := map[string]any{"entry": "https://example.test/import", "family": "ssrf", "component": "custom-fetcher"}
	factID, err := tools.ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Controllable import parameters",
		"confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	output, failed := callIntent(t, tools, map[string]any{
		"summary":    "原Intent",
		"parent_ids": []int64{factID},
		"route":      route,
	})
	if failed {
		t.Fatal(output)
	}
	intentID := parseCreatedIntentID(t, output)
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	tools.SetContinueWork(func(int64, string) error { return nil })
	call := func(parent int64) (string, bool) {
		raw, _ := json.Marshal(map[string]any{
			"intent_id":  intentID,
			"message":    "Continue",
			"parent_ids": []int64{parent},
			"route":      route,
		})
		res, err := tools.continueIntent().Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	out, failed := call(factID)
	if !failed || !strings.Contains(out, "No new facts discovered") {
		t.Fatalf("Duplicate使用同一依据不得Continue：%s", out)
	}
	nextID, err := tools.ts.AddNode(db.KindFact, map[string]any{
		"summary":    "Callback hit",
		"evidence":   "DNS probe=new",
		"confidence": "observed",
		"outcome":    "progress",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tools.ts.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	out, failed = call(nextID)
	if failed {
		t.Fatalf("新事实应允许原IntentContinue：%s", out)
	}
}
