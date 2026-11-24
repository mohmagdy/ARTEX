package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"User paused the task via the task control interface (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run is actively cancelled; running intents return to frontier(open) and will be re-claimed and executed from the start upon task resumption.")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestration Agent paused the task",
		"The orchestrator Agent invoked pause_task to suspend this task. This Planner/Worker run is actively cancelled; running intents roll back to frontier(open) and re-execute upon recovery.")
	AbortTaskDeleted = cause("task_deleted", "Task deleted.",
		"Task is being deleted (DELETE /api/tasks/{id}); the deletion barrier has terminated the running Planner, Worker, and main Agent; this run's results will no longer be used.")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored task's paused state",
		"Backend startup restored paused tasks from persisted database state. This run was cancelled; normally no Agent is running during the restore phase.")
	AbortGoalMet = cause("goal_met", "Planner determined task goal achieved",
		"The planner marks the task as done and cancels running workers; these intents are labeled stopped, not failed.")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout cleanup wait time exhausted",
		"After task timeout, wait for running Workers to finish gracefully, but 90s drain window is insufficient, so hard cancel executes; intent marked exhausted, facts and assets written during teardown are retained.")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"The planner invoked kill_work to actively terminate this intent, usually indicating a deviated direction or no further value; the intent is marked stopped and will not auto-reclaim.")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"User paused running Worker. This call is cancelled, intent set to paused; registered intents, facts, vulnerabilities, and activity records are retained and will re-execute from start upon resume.")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"User deleted a running Worker. This call is cancelled; after the Worker exits write mode, the server handles the intent per user-selected deletion mode—soft delete marks it deleted while retaining all outputs, hard delete cascades removal of the intent and all downstream nodes it exclusively supports")
	AbortWorkFinished = cause("work_finished", "Worker finished normally and released context",
		"Worker finished normally; the engine releases its context resources in detachWork. This is not a runtime interruption; if it appears in an interruption message, a race condition occurred between cancellation and teardown events.")
	AbortPausedRaceGuard = cause("paused_race_guard", "New run rejected during task pause",
		"When a task is paused, the engine rejects new execution contexts to prevent races between claim and pause from causing Workers to continue; claimed intents are returned to the frontier.")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"User clicked stop: actively terminate this round of the main Agent or session Agent. Existing activity records are preserved; continue sending the next message.")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task paused and terminated main Agent conversation",
		"When the user pauses the task, the running main Agent conversation is also cancelled. Existing activity records are retained; upon resuming, this round's messages will not replay automatically.")
	AbortChatTurnFinished = cause("chat_turn_finished", "This conversation round has ended normally and context released",
		"This conversation round ended normally; the server is releasing the context resources for this round. This is not a runtime interruption; if it appears in an interruption message, it indicates a race between cancellation and teardown events.")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process shutting down",
		"Backend process received SIGINT or SIGTERM; restarting, updating, or shutting down. All running Agents are cancelled; after restart, any leftover running intents reset to open and re-execute.")
	AbortRunHardTimeout = cause("run_hard_timeout", "Single-run hard timeout fallback triggered",
		"If a single run exceeds the soft wall-clock budget plus grace period, it means a model request or tool took too long to respond, preventing normal turn-boundary cleanup. Check the last tool call that did not return before interruption.")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached deadline",
			"Upstream context reached deadline, but the setter did not attach a named cause via WithTimeoutCause:" + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller missing named reason",
			"Upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register the cause in agent/cancelcause.go and wire it to this cancellation point.", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
