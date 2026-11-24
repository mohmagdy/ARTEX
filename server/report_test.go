package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTaskReportRendersConfirmedFindingsWithReplayableRaw checks the whole
// deliverable path: confirmed-only selection, report sections, and raw packets
// reconstructed from bound evidence snapshots.
func TestTaskReportRendersConfirmedFindingsWithReplayableRaw(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding.TaskID == nil {
		t.Fatal(err)
	}
	taskID := *finding.TaskID

	seedServerEvidenceFlow(t, s, "base", []byte("owner body"))
	seedServerEvidenceFlow(t, s, "proof", []byte(`{"order":"victim"}`))
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("POST", base, `{'traffic_refs':[{'traffic_id':'base','role':'baseline','note':'Read using victim's own account'},{'traffic_id':'proof','role':'proof'}]}`); w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	if _, err = s.m.pg.Exec(`INSERT INTO finding_report_sections(finding_id,description,impact,remediation,session)
VALUES($1,'订单Interface只校验登录态，不校验归属。','1. 读取他人订单。','1. 按Will话用户校验归属。','Test account A')`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.SetFindingStatus(f.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	pending, err := s.m.pg.GetTask(taskID)
	if err != nil || pending == nil {
		t.Fatal(err)
	}
	if _, err = s.evidenceStore().Record(t.Context(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: pending.ExplorationID, Summary: "UnconfirmedVulnerability", Severity: "critical",
	}, nil); err != nil {
		t.Fatal(err)
	}

	w := req("GET", fmt.Sprintf("/api/report?task=%d", taskID), "")
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	md := w.Body.String()

	for _, want := range []string{
		"# Evidence API",
		"## Vulnerability Level\n\nLow",
		"## Vulnerability Type\n\nTEST",
		"## Vulnerability URL\n\nhttp://evidence.local/",
		"## Vulnerability Description\n\n订单Interface只校验登录态，不校验归属。",
		"## Test account and session context\n\nTest account A",
		"### Step 1（Compare）",
		"Read using the victim's own account",
		"```http\nPOST / HTTP/1.1\r\nHost: evidence.local\n```",
		"```http\nHTTP/1.1 200 OK\r\n",
		"owner body",
		"### Step 2（Verify）",
		`{"order":"victim"}`,
		"Result: HTTP 200",
		"## Vulnerability Impact\n\n1. 读取他人订单。",
		"## Remediation Advice\n\n1. 按Will话用户校验归属。",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n---\n%q", want, md)
		}
	}
	urlBlock := md[strings.Index(md, "## Vulnerability URL"):]
	if end := strings.Index(urlBlock, "\n## "); end >= 0 {
		urlBlock = urlBlock[:end]
	}
	if strings.Count(urlBlock, "http://evidence.local/") != 1 {
		t.Errorf("duplicate URLs must collapse to one line\n---\n%s", urlBlock)
	}
	for _, unwanted := range []string{"UnconfirmedVulnerability", "Task objective", "Generation time", "Test Asset范围", "Unbound", "Pending supplement"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("report must not contain %q\n---\n%s", unwanted, md)
		}
	}
}

// TestTaskReportFallsBackToSummaryWithoutAnnotation keeps legacy findings
// renderable: old rows have no deliverable sections, so summary stands in and
// nothing is annotated as missing.
func TestTaskReportFallsBackToSummaryWithoutAnnotation(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding.TaskID == nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.SetFindingStatus(f.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE findings SET evidence=$2 WHERE id=$1`, f.FindingID, "curl -i http://evidence.local/"); err != nil {
		t.Fatal(err)
	}

	w := req("GET", fmt.Sprintf("/api/report?task=%d", *finding.TaskID), "")
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	md := w.Body.String()
	if !strings.Contains(md, "## Vulnerability Description\n\nbound evidence") {
		t.Errorf("legacy summary must fill the description:\n%s", md)
	}
	if !strings.Contains(md, "## Vulnerability reproduction steps (POC)\n\n```\ncurl -i http://evidence.local/") {
		t.Errorf("unbound finding must keep its PoC text:\n%s", md)
	}
	for _, unwanted := range []string{"Pending supplement", "Unbound", "Placeholder"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("report must not contain %q\n%s", unwanted, md)
		}
	}
}
