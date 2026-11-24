package server

import (
	"encoding/json"
	"log"
)

// seedFindingReportFields adds the deliverable sections to an already-seeded
// report_finding tool. SeedTool is first-insert-only, so without this migration
// existing installs would never see the new parameters. Existing properties,
// descriptions, agent bindings and enabled flags are preserved.
func (s *Server) seedFindingReportFields() {
	const flag = "finding_report_sections_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	row, err := s.m.pg.GetTool("report_finding")
	if err != nil || row == nil || !row.System {
		return
	}
	var schema map[string]any
	if err = json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
		log.Printf("[report] upgrade report_finding schema: %v", err)
		return
	}
	props := objectProperty(schema, "properties")
	for name, field := range map[string]any{
		"description": map[string]any{"type": "string", "description": "Vulnerability description (deliverable style): how the feature works, root cause, attacker capabilities; state verified facts only, no process narration"},
		"impact":      map[string]any{"type": "string", "description": "Vulnerability Impact (Delivery Format): Verified data/permission impact, quantified per line"},
		"remediation": map[string]any{"type": "string", "description": "Remediation suggestions (delivery style): executable parameter-level fixes, itemized"},
		"session":     map[string]any{"type": "string", "description": "Optional: test account and session context (role, account identifier, verification Cookie/token, account source, isolation method)"},
	} {
		if _, exists := props[name]; !exists {
			props[name] = field
		}
	}
	required, _ := schema["required"].([]any)
	for _, name := range []string{"description", "impact", "remediation"} {
		found := false
		for _, v := range required {
			if v == name {
				found = true
				break
			}
		}
		if !found {
			required = append(required, name)
		}
	}
	schema["required"] = required

	raw, err := json.Marshal(schema)
	if err != nil {
		log.Printf("[report] upgrade report_finding schema: %v", err)
		return
	}
	result, err := s.m.pg.Exec(`UPDATE tools SET schema=$2,updated_at=now() WHERE key=$1 AND system AND schema=$3`, "report_finding", string(raw), string(row.Schema))
	if err != nil {
		log.Printf("[report] upgrade report_finding schema: %v", err)
		return
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return // concurrent user edit; retry on next startup
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[report] report_finding now includes delivery report section fields (one-time)")
}
