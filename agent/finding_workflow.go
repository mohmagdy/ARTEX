package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const findingIDGuidance = "\n\n**Vulnerability ID Convention**: finding_id is the independent vulnerability record ID; finding_node_id is the exploration node ID. list_findings / list_task_findings / node_detail / get_task_node_detail ids remain exploration node IDs; read the independent number from the same response's finding_id. get_finding_traffic / bind_finding_traffic use the independent finding_id. Old update_finding_report's finding_id parameter still takes finding_node_id. Do not use the first row's number from report_finding for evidence tools, nor guess other numbers after encountering ID errors."

// reportFindingDeliverableNote is appended at runtime so existing databases
// receive it without reseeding the seeded tool description.
const reportFindingDeliverableNote = "\ndescription / impact / remediation are written verbatim into the delivery report: state functionality, root cause, verified impact, and actionable fixes; omit tool names, retrieval processes, or procedural notes like 'unbound traffic'. session is optional, include account and session context if re-verification is needed."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description()+reportFindingDeliverableNote, schema)
				}
			case "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = reportFindingDeliverableNote + "Default traffic binding is handled by the Report Agent before report generation. Reporters must retain verification commands, key outputs, existing real traffic IDs, and their purposes in the evidence field for the Report Agent to cross-check against execution records; no extra packet queries are needed for binding. Explicit immediate binding is also supported: traffic_refs or evidence_hint_id can submit pre-verified references, where the latter reads structured references from the task's specified hint; any invalid reference causes the entire submission to fail. TCP or packet-less flows do not require these optional parameters. Returns finding_id and finding_node_id representing independent records and exploration nodes respectively."
		case "add_hint", "add_task_hint":
			note = "When handing over confirmed vulnerabilities, retain verified traffic IDs, usage, descriptions, and order in the corresponding hint's traffic_refs (single item at root level, batch items in corresponding hints elements), and explain in text what specific vulnerability it proves. Callers must not hand over only text while discarding existing traffic references. Unverified candidates cannot be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic Evidence Handoff (Optional)**: Auto-binding defaults to completion by the Report Agent after vulnerability entry but before report writing. Reporters should retain verification commands, key outputs, existing real traffic IDs, and their purposes in evidence; tasks carry intent_id for Report Agent traceability; no extra packet queries needed for binding. When Auto/Planner submits on behalf of the executor, do not discard the executor's existing references. add_hint / add_task_hint can handoff via traffic_refs; explicit immediate binding remains compatible with report_finding's traffic_refs / evidence_hint_id. TCP or packet-less flows register normally; never guess IDs or re-probe solely to supplement packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "When the platform conversation lacks task context, do not directly call report_finding; instead, use add_task_hint to hand off to an existing corresponding task, let the task Agent register it, and verify results with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "Before declaring target completion, submit/handover all current evidence. Do not end the task or cancel the Worker solely because a text vulnerability is registered while evidence handover is incomplete; no packet capture is required or forced if no packets exist."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "Observe: Use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer human questions about current progress."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	// SRC 收取标准只在 agent 能产出 finding 时Injection(report_finding 在工具集Middle);
	// 只读角色(list_findings 旁观者等)不背这段纪律。
	if has["report_finding"] {
		guidance = findingGuidanceWithStandards(guidance)
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "Optional: verified traffic references matching specific vulnerabilities mentioned in this prompt, kept in order; after handoff, report_finding can pass evidence_hint_id to carry these references.", "items": obj(map[string]any{"traffic_id": str("Real traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("What conclusions does this traffic support")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be this task's hint node (inherited hints cannot be directly bound)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
