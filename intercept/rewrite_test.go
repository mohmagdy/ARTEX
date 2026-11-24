package intercept

import (
	"encoding/json"
	"testing"
)

func TestReviewEditContractAndNarrowing(t *testing.T) {
	before := json.RawMessage(`{"command":"fixture","timeout":30,"threads":8}`)
	if !NarrowingEdit(before, []byte(`{"command":"fixture","timeout":15,"threads":2}`)) {
		t.Fatal("safe reduction rejected")
	}
	for _, s := range []string{`{"command":"new","timeout":15,"threads":2}`, `{"command":"fixture","timeout":0,"threads":2}`, `{"command":"fixture","timeout":31,"threads":2}`, `{"timeout":15}`} {
		if NarrowingEdit(before, []byte(s)) {
			t.Fatal("unsafe automatic rewrite", s)
		}
	}
	valid := `{"decision":"allow","comment":"Actual operation:收窄并发; Consequences after success:降低负载; Matched rule:A1","rule_id":"A1","edited_arguments":{"threads":2}}`
	v := ParseVerdict(valid)
	if v.Action != "allow" || v.RuleCode != "A1" || len(v.EditedArguments) == 0 {
		t.Fatal(v)
	}
	for _, s := range []string{valid[:len(valid)-1], `{"decision":"allow","comment":"Actual operation:收窄; Consequences after success:降负载; Matched rule:A1","edited_arguments":{}}`} {
		if ParseVerdict(s).Action != "" {
			t.Fatal("incomplete edit accepted")
		}
	}
}
