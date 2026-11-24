package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "Model ended round normally but left no text summary; facts and assets rely on this round's tool calls.",
	harness.ReasonMaxTurns:          "MaxTurns reached: SDK has finished cleanup and persisted facts/assets; intent marked as exhausted so the planner can pivot instead of treating it as failure.",
	harness.ReasonTimeout:           "MaxDuration reached: running tools are interrupted and cleanup runs locally, persisting discovered facts/assets; intent marked as exhausted.",
	harness.ReasonModelError:        "On model or API call failure (network, auth, rate limit, vendor 5xx, etc.), after exhausting retries, mark the intent as blocked—transport layer faults mean this intent likely never truly probed; inspect its execution via get_worker_trace before deciding to reroute or change approach.",
	harness.ReasonBlockingLimit:     "Context length hit hard limit; request intercepted before send; narrow intent granularity or compress tool output",
	harness.ReasonPromptTooLong:     "Prompt too long and context compression retries exhausted; execution halted",
	harness.ReasonImageError:        "Current model does not support multimodal content in this round; switch to a vision-capable model or avoid returning images from tools",
	harness.ReasonStopHookPrevented: "Stop hook blocked this round's end, then failed to continue; check if task Guard rules are too strict",
	harness.ReasonHookStopped:       "Tool or hook actively stopped further execution, e.g., out-of-bounds target or disabled command; check the last tool_result's interception note.",
	harness.ReasonAbortedStreaming:  "Execution cancelled during model output streaming",
	harness.ReasonAbortedTools:      "Cancelled during tool execution phase",
}

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var sum string
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "Failed to retrieve cancellation reason"
		}
		stage := "Executing..."
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = "Model output phase"
		case harness.ReasonAbortedTools:
			stage = "Tool execution phase"
		}
		sum = "(Execution interrupted:" + short + "; Paused" + stage + progressSuffix(term, tr) + "Incomplete."
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		sum = "(reached execution budget cap" + string(reason) + "), already finalized and written back as facts" + progressSuffix(term, tr) + "; no textual summary this round)"
	} else {
		hint := terminalReasonHint(reason)
		sum = "(no text summary, terminal state" + terminalReasonLabel(reason) + "：" + firstLine(hint, 80) + "）"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	fmt.Fprintf(&b, "- **Final State**: '%s' - %s\n", displayReason, terminalReasonHint(reason))
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, "- **Interruption Reason** ('%s'): %s\n", code, why)
		} else {
			b.WriteString("- **Interruption Reason**: Unable to retrieve; the canceller may not have attached a named cause via context.WithCancelCause\n")
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **Underlying error**: '%v'\n", term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output generated before cancellation**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, "- **Executed**: %d model turns\n", term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, "- **Runtime duration**: %s\n", roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, "- **Cumulative tokens**: input %d / output %d / cache read %d / cache write %d\n",
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	if tr.name == "" {
		b.WriteString("- **Tool Invocation**: Run ended without issuing any tool calls\n")
	} else if tr.pending {
		fmt.Fprintf(&b, "- **Tool currently executing on interruption**: `%s` (ran for %s, **no result returned**)\n\n  ```json\n  %s\n  ```\n",
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else {
		fmt.Fprintf(&b, "- **Last tool before interruption**: '%s' (returned normally)\n", tr.name)
	}
	return sum, b.String()
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason harness.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return "Running context cancelled, but no Terminal events generated at the lower level"
	}
	return "Unknown terminal state; harness may have added a new TerminalReason, please supplement reasonHint"
}

func progressSuffix(term *harness.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d rounds", term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "Running..." + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
