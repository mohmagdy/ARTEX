package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 票据 01：oob_generate / oob_poll 两个 worker 工具。
// Will话接缝 oobSession 把 internal/oob 的真实 Interactsh Will话隔离在工具层之下：
// 编排Test用假替身，集成Test（票据 05）用受控 Interactsh Service。

// OOBInteraction is one callback the OOB service recorded for our probes.
type OOBInteraction struct {
	Protocol     string `json:"protocol"`
	UniqueID     string `json:"probe_id"`
	FullID       string `json:"full_id,omitempty"`
	Remote       string `json:"remote,omitempty"`
	Raw          string `json:"raw,omitempty"`
	TimestampISO string `json:"timestamp,omitempty"`
}

// oobSession is the seam between the tools and the Interactsh client.
type oobSession interface {
	// Generate returns (probeID, canonicalHost) for one fresh callback address.
	Generate() (string, string, error)
	// Poll waits up to `wait` for new interactions and returns them.
	Poll(wait time.Duration) ([]OOBInteraction, error)
	Close() error
}

const (
	oobMaxAddresses = 5
	oobDefaultWait  = 5 * time.Second
	oobMaxWait      = 30 * time.Second
)

// oobSeededTools 构造 OOB 工具的「seed 目录壳」：nil Will话Version，只用于
// toolcatalog 读 Name/Description/Schema 入库播种，绝不 Call。
func (t *ToolSet) oobSeededTools() []actool.CoreTool {
	return []actool.CoreTool{t.oobGenerate(nil), t.oobPoll(nil)}
}

// oobGenerate issues fresh callback addresses. count defaults to 1, max 5.
func (t *ToolSet) oobGenerate(s oobSession) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "oob_generate",
		Description: "Generate an out-of-band (OOB) callback address (Interactsh) specific to this execution run. Used for validation requiring out-of-band confirmation such as deserialization, SSRF, SSTI/XXE/file reads: embed the callback domain into the payload sent to the target, then query with oob_poll to check for received callbacks. The address is valid only for this run; generate multiple independent probes only when a single validation requires them, defaulting to 1.",
		Schema: obj(map[string]any{
			"count": map[string]any{"type": "integer", "description": "Count to generate, default 1, max 5"},
		}),
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Count int `json:"count"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Count < 0 || a.Count > oobMaxAddresses {
				return actool.Errorf(fmt.Sprintf("count must be between 1 and %d (default 1)", oobMaxAddresses)), nil
			}
			if a.Count == 0 {
				a.Count = 1
			}
			probes := make([]map[string]string, 0, a.Count)
			for i := 0; i < a.Count; i++ {
				id, host, err := s.Generate()
				if err != nil {
					if saveErr := t.recordOOBUnavailable(err); saveErr != nil {
						return actool.Errorf(err.Error()), nil
					}
					return jsonResult(map[string]any{
						"probes": probes,
						"status": "service_unavailable",
						"error":  err.Error(),
					})
				}
				probes = append(probes, map[string]string{"probe_id": id, "url": host, "domain": host, "http_url": "http://" + host})
			}
			return jsonResult(map[string]any{
				"probes": probes,
				"hint":   "After embedding the callback domain in the payload and sending it to the target, wait for the callback via oob_poll; receiving the callback is only intermediate evidence and still requires completing the exploitation chain per standard cards.",
			})
		},
	})
}

// oobPoll waits (bounded) for OOB callbacks and returns them.
func (t *ToolSet) oobPoll(s oobSession) actool.CoreTool {
	var mu sync.Mutex
	var pending []OOBInteraction
	return actool.Build(actool.Spec{
		Name:        "oob_poll",
		Description: "Wait for and return out-of-band callbacks (paired with oob_generate). Poll with a bounded wait; only a healthy completed observation window warrants concluding 'no callbacks yet'—service unavailability will explicitly report service_unavailable, so do not mistake failures for lack of vulnerabilities. Matching callbacks and empty windows for this round will be automatically written back as out-of-band/negative facts to the current intent; callbacks are intermediate evidence only and still require verification of actual impact, never auto-generating findings or severity.",
		Schema: obj(map[string]any{
			"probe_id": str("Optional: return only interactions for specified probes; keep others for later queries"),
			"wait":     map[string]any{"type": "integer", "description": fmt.Sprintf("Wait seconds, default %d, max %d", int(oobDefaultWait.Seconds()), int(oobMaxWait.Seconds()))},
		}),
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			mu.Lock()
			defer mu.Unlock()
			var a struct {
				Wait    int    `json:"wait"`
				ProbeID string `json:"probe_id"`
			}
			_ = json.Unmarshal(in, &a)
			wait := oobDefaultWait
			if a.Wait > 0 {
				if a.Wait > int(oobMaxWait.Seconds()) {
					return actool.Errorf(fmt.Sprintf("Wait at most %d seconds", int(oobMaxWait.Seconds()))), nil
				}
				wait = time.Duration(a.Wait) * time.Second
			}
			its, err := s.Poll(wait)
			if err != nil {
				outcome := "service_unavailable"
				summary := "OOB service unavailable; this round did not prove the target is clean"
				if errors.Is(err, errNoCompletedPoll) || errors.Is(err, errSessionClosed) {
					outcome = "observation_incomplete"
					summary = "OOB observation window incomplete; cannot determine if callback exists"
				}
				out := map[string]any{
					"interactions": []OOBInteraction{},
					"status":       outcome,
					"error":        err.Error(),
				}
				switch {
				case errors.Is(err, errSessionClosed):
					out["hint"] = "This OOB session is closed (run ended or restarted and invalidated); the observation window is incomplete; to continue validation, use oob_generate to reassign a callback address."
				case outcome == "service_unavailable":
					out["hint"] = "OOB service currently unavailable, does not affect other validations; for stable out-of-band validation, configure a custom Interactsh service (server_url + token) in config.json's oob block, or retry later."
				case outcome == "observation_incomplete":
					out["hint"] = "No polling completed within the observation window, often caused by OOB service failures; can retry later or configure a custom Interactsh service (oob block in config.json)."
				}
				if id, saveErr := t.recordOOBOutcome(outcome, summary, "", err.Error()); saveErr == nil && id > 0 {
					out["fact_id"] = id
				}
				return jsonResult(out)
			}
			pending = append(pending, its...)
			its = []OOBInteraction{}
			remaining := make([]OOBInteraction, 0)
			for _, interaction := range pending {
				if a.ProbeID == "" || interaction.UniqueID == a.ProbeID {
					its = append(its, interaction)
				} else {
					remaining = append(remaining, interaction)
				}
			}
			pending = remaining
			out := map[string]any{
				"interactions": its,
				"status":       "ok",
				"count":        strconv.Itoa(len(its)),
			}
			outcome := "no_interaction"
			summary := "No callbacks received within the OOB observation window (does not imply no vulnerabilities on target)"
			detail := fmt.Sprintf("No matching callback received within the %s healthy-completion observation window.", wait)
			if len(its) > 0 {
				outcome = "progress"
				summary = fmt.Sprintf("Received %d interactions with diplomatic evidence (intermediate proof, no confirmed harm yet)", len(its))
				detail = oobInteractionDetail(its)
			}
			evidence := ""
			if len(its) > 0 {
				evidence = detail
			}
			if id, saveErr := t.recordOOBOutcome(outcome, summary, detail, evidence); saveErr == nil && id > 0 {
				out["fact_id"] = id
			}
			return jsonResult(out)
		},
	})
}

func oobInteractionDetail(its []OOBInteraction) string {
	parts := make([]string, 0, len(its))
	for _, it := range its {
		part := it.Protocol + " probe=" + it.UniqueID
		if it.Remote != "" {
			part += " remote=" + it.Remote
		}
		if it.TimestampISO != "" {
			part += " at=" + it.TimestampISO
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

func oobToolsForRun(t *ToolSet, s oobSession) []actool.CoreTool {
	if s == nil || t == nil {
		return nil
	}
	return []actool.CoreTool{t.oobGenerate(s), t.oobPoll(s)}
}

// recordOOBOutcome persists one handler-owned route fact while retaining the
// worker's intent. It deliberately stores interaction metadata only: raw
// callback bodies may contain target data or secrets and remain in the trace.
func (t *ToolSet) recordOOBOutcome(outcome, summary, detail, evidence string) (int64, error) {
	if t == nil || t.ts == nil || t.ownerNode <= 0 {
		return 0, nil
	}
	payload := map[string]any{
		"summary":    summary,
		"detail":     detail,
		"confidence": "observed",
		"outcome":    outcome,
		"route": map[string]any{
			"outcome": outcome,
		},
	}
	if evidence != "" {
		payload["evidence"] = evidence
	}
	if parent, err := t.ts.GetNode(t.ownerNode); err == nil && parent != nil {
		var pp map[string]any
		if json.Unmarshal(parent.Payload, &pp) == nil {
			if route, ok := pp["route"]; ok {
				payload["route"] = route
				if m, ok := payload["route"].(map[string]any); ok {
					m["outcome"] = outcome
				}
			}
		}
	}
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, nil)
	if err != nil {
		return 0, err
	}
	if err := t.ts.Link(t.ownerNode, db.RelYields, id); err != nil {
		return id, err
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordOOBUnavailable(err error) error {
	if t == nil || t.ts == nil || t.ownerNode <= 0 {
		return nil
	}
	if _, saveErr := t.recordOOBOutcome("service_unavailable", "OOB service unavailable; this round did not prove the target is clean", "", err.Error()); saveErr != nil {
		return saveErr
	}
	return nil
}
