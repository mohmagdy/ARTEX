package db

import (
	"context"
	"testing"
)

// TestRetestConsecutiveInconclusive VerifySRC Re-test discipline的「连续」语义：
// 连续 2 次 inconclusive → false_positive；Middle间一次 reproduced 断链重数，
// 之后单次 inconclusive 不触发False positive判定。
func TestRetestConsecutiveInconclusive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("retest-consecutive-test", "Test target")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	out, err := es.RecordFinding(context.Background(), RecordFindingInput{
		ExplorationID: expID,
		VulnClass:     "sqli", Severity: "high",
		Summary: "Injection", Evidence: "poc", Worker: "worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM findings WHERE id=$1`, out.FindingID)

	ctx := context.Background()

	// First1 次 inconclusive：不触发False positive。
	_ = runRetestForFinding(t, d, ctx, out.FindingID, "inconclusive", "First attempt inconclusive")
	if s := findingStatusByID(t, d, out.FindingID); s != FindingPending {
		t.Fatalf("First1 次 inconclusive 后Status = %q, want pending", s)
	}

	// Middle间一次 reproduced：断链 + 佐证有效。
	_ = runRetestForFinding(t, d, ctx, out.FindingID, "reproduced", "Reproduction success")

	// 之后单次 inconclusive：连续数只有 1，不触发False positive。
	_ = runRetestForFinding(t, d, ctx, out.FindingID, "inconclusive", "Unable to confirm again")
	if s := findingStatusByID(t, d, out.FindingID); s != FindingPending {
		t.Fatalf("断链后单次 inconclusive Status = %q, want pending", s)
	}

	// 再来一次 inconclusive：连续数 2 → False positive。
	_ = runRetestForFinding(t, d, ctx, out.FindingID, "inconclusive", "Third attempt inconclusive")
	if s := findingStatusByID(t, d, out.FindingID); s != FindingFalsePositive {
		t.Fatalf("连续 2 次 inconclusive 后Status = %q, want false_positive", s)
	}
}

// runRetestForFinding 走真实复测流程：建复测(含Will话) → 启动 → 记录Conclusion → 完成。
func runRetestForFinding(t *testing.T, d *DB, ctx context.Context, findingID int64, verdict, summary string) *FindingRetest {
	t.Helper()
	r, _, created, err := d.CreateFindingRetest(ctx, findingID, "")
	if err != nil || r == nil {
		t.Fatalf("CreateFindingRetest: %v %v", r, err)
	}
	if !created {
		t.Fatalf("Re-scan deduplicated (no concurrent active rescan): finding=%d", findingID)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, summary, "evidence markdown"); err != nil {
		t.Fatalf("RecordFindingRetestResult(%s): %v", verdict, err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatalf("FinishFindingRetest(%s): %v", verdict, err)
	}
	return r
}

func findingStatusByID(t *testing.T, d *DB, id int64) string {
	t.Helper()
	f, err := d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): %v %v", id, f, err)
	}
	return f.Status
}
