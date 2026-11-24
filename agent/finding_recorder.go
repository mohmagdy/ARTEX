package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "**Vulnerability Traffic Evidence (optional)**: When calling report_finding to report a vulnerability, if you have HTTP requests/responses already reviewed and confirmed to support the vulnerability conclusion, bind their real IDs to traffic_refs in reproduction order; domain and time are only for candidate filtering, not for inferring association. For non-HTTP vulnerabilities like TCP, or when data is uncollected or lacks exact matches, omit or pass [], keeping command outputs and logs as verifiable evidence in evidence; suggest explaining why IDs were not bound. Do not guess IDs or repeat probes solely to patch missing packets."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
