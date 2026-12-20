package agent

import "testing"

func TestEvaluateReviewGatesPass(t *testing.T) {
	report := EvaluateReviewGates(ReviewGateInput{
		Targets:          []string{"api.example.com"},
		InScope:          []string{"example.com"},
		Exclusions:       []string{"admin.example.com"},
		Intrusive:        false,
		IntrusiveAllowed: false,
		FindingSummary:   "IDOR exposes another tenant's invoice",
		EvidenceRefs:     []string{"1700000000-0005"},
		Verdict:          "reproduced",
		NegativeControl:  "own-tenant request returns 200 with own invoice only",
		Reproof: &ReproofCheck{
			ID:         "v1",
			Cmd:        "verify_idor",
			ExpectExit: 0,
			ActualExit: 0,
			Executed:   true,
		},
	})
	if !report.Passed || report.HardFailed || !report.CanOverrideWithLLM() {
		t.Fatalf("expected gates to pass, got %+v", report)
	}
}

func TestEvaluateReviewGatesHardFailures(t *testing.T) {
	tests := []struct {
		name string
		in   ReviewGateInput
		want string
	}{
		{
			name: "out_of_scope",
			in: ReviewGateInput{
				Targets:        []string{"evil.other.org"},
				InScope:        []string{"example.com"},
				FindingSummary: "valid summary",
				EvidenceRefs:   []string{"ev1"},
			},
			want: "scope:",
		},
		{
			name: "excluded_target",
			in: ReviewGateInput{
				Targets:        []string{"admin.example.com"},
				InScope:        []string{"example.com"},
				Exclusions:     []string{"admin.example.com"},
				FindingSummary: "valid summary",
				EvidenceRefs:   []string{"ev1"},
			},
			want: "scope:",
		},
		{
			name: "missing_evidence",
			in: ReviewGateInput{
				FindingSummary: "valid summary",
				EvidenceRefs:   nil,
			},
			want: "evidence:",
		},
		{
			name: "missing_negative_control",
			in: ReviewGateInput{
				FindingSummary: "valid summary",
				EvidenceRefs:   []string{"ev1"},
				Verdict:        "fixed",
			},
			want: "negative_control:",
		},
		{
			name: "failed_reproof",
			in: ReviewGateInput{
				FindingSummary: "valid summary",
				EvidenceRefs:   []string{"ev1"},
				Reproof: &ReproofCheck{
					ID:         "r1",
					Cmd:        "curl test",
					ExpectExit: 0,
					ActualExit: 1,
					Output:     "404",
					Executed:   true,
				},
			},
			want: "reproof:",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := EvaluateReviewGates(tc.in)
			if rep.Passed || !rep.HardFailed || rep.CanOverrideWithLLM() {
				t.Fatalf("expected hard fail for %s, got %+v", tc.name, rep)
			}
			if len(rep.Reasons) == 0 {
				t.Fatalf("expected non-empty reasons")
			}
		})
	}
}
