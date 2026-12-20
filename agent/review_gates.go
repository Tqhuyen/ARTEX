package agent

import (
	"fmt"
	"strings"
)

// GateStatus is the deterministic outcome of a single pre-LLM review gate.
type GateStatus string

const (
	GatePass GateStatus = "pass"
	GateFail GateStatus = "fail"
	GateSkip GateStatus = "skip"
)

// GateResult captures one deterministic check ahead of an LLM reviewer/retester.
type GateResult struct {
	Gate   string     `json:"gate"`
	Status GateStatus `json:"status"`
	Detail string     `json:"detail"`
}

// ReviewGateReport aggregates all deterministic gates for a finding/retest claim.
// Hard failures cannot be overridden by an LLM verdict.
type ReviewGateReport struct {
	Passed     bool         `json:"passed"`
	HardFailed bool         `json:"hard_failed"`
	Gates      []GateResult `json:"gates"`
	Reasons    []string     `json:"reasons,omitempty"`
}

// CanOverrideWithLLM reports whether an LLM judge is allowed to confirm a claim
// after deterministic gates have run. Any hard failure forbids override.
func (r ReviewGateReport) CanOverrideWithLLM() bool {
	return !r.HardFailed
}

// ReproofCheck describes an optional deterministic command/exit-code check.
type ReproofCheck struct {
	ID         string
	Cmd        string
	ExpectExit int
	ActualExit int
	Output     string
	Executed   bool
}

// ReviewGateInput supplies the structured evidence for EvaluateReviewGates.
type ReviewGateInput struct {
	// Target scope check (skipped when InScope is empty).
	Targets          []string
	InScope          []string
	Exclusions       []string
	Intrusive        bool
	IntrusiveAllowed bool

	// Evidence check.
	FindingSummary string
	EvidenceRefs   []string

	// Retest negative-control check (enforced when Verdict is reproduced/fixed).
	Verdict         string
	NegativeControl string

	// Optional deterministic reproof check.
	Reproof *ReproofCheck
}

// EvaluateReviewGates runs deterministic hard gates ahead of an LLM reviewer.
// Inspired by doomsday's fleet review gates: scope, evidence, negative control,
// and reproof run deterministically and cannot be overruled by a model.
func EvaluateReviewGates(in ReviewGateInput) ReviewGateReport {
	var report ReviewGateReport
	add := func(gate string, status GateStatus, detail string) {
		report.Gates = append(report.Gates, GateResult{Gate: gate, Status: status, Detail: detail})
		if status == GateFail {
			report.HardFailed = true
			report.Reasons = append(report.Reasons, gate+": "+detail)
		}
	}

	// 1. Scope gate.
	if len(in.InScope) > 0 {
		if len(in.Targets) == 0 {
			add("scope", GateFail, "no target declared for verification")
		} else if detail, ok := evaluateScopeGate(in.Targets, in.InScope, in.Exclusions, in.Intrusive, in.IntrusiveAllowed); ok {
			add("scope", GatePass, detail)
		} else {
			add("scope", GateFail, detail)
		}
	} else {
		add("scope", GateSkip, "no scope allowlist declared")
	}

	// 2. Evidence gate.
	summary := strings.TrimSpace(in.FindingSummary)
	validRefs := 0
	for _, ref := range in.EvidenceRefs {
		if strings.TrimSpace(ref) != "" {
			validRefs++
		}
	}
	switch {
	case summary == "":
		add("evidence", GateFail, "finding summary is empty")
	case validRefs == 0:
		add("evidence", GateFail, "claim has no evidence references")
	default:
		add("evidence", GatePass, fmt.Sprintf("%d evidence reference(s) attached", validRefs))
	}

	// 3. Negative-control gate (for reproduced / fixed verdicts).
	verdict := strings.ToLower(strings.TrimSpace(in.Verdict))
	switch verdict {
	case "reproduced", "fixed":
		if strings.TrimSpace(in.NegativeControl) == "" {
			add("negative_control", GateFail, fmt.Sprintf("verdict %q requires a negative control observation", verdict))
		} else {
			add("negative_control", GatePass, "negative control recorded")
		}
	case "":
		add("negative_control", GateSkip, "no verdict supplied")
	default:
		add("negative_control", GateSkip, fmt.Sprintf("verdict %q does not require negative control", verdict))
	}

	// 4. Deterministic reproof gate (optional).
	if in.Reproof == nil || strings.TrimSpace(in.Reproof.Cmd) == "" {
		add("reproof", GateSkip, "no deterministic reproof check declared")
	} else if !in.Reproof.Executed {
		add("reproof", GateFail, fmt.Sprintf("%s: reproof check was not executed", in.Reproof.ID))
	} else if in.Reproof.ActualExit != in.Reproof.ExpectExit {
		out := strings.TrimSpace(in.Reproof.Output)
		if len(out) > 200 {
			out = out[:200] + "…"
		}
		add("reproof", GateFail, fmt.Sprintf("%s: exit %d, want %d: %s", in.Reproof.ID, in.Reproof.ActualExit, in.Reproof.ExpectExit, out))
	} else {
		add("reproof", GatePass, fmt.Sprintf("%s: exit %d", in.Reproof.ID, in.Reproof.ActualExit))
	}

	report.Passed = !report.HardFailed
	return report
}

func evaluateScopeGate(targets, inScope, exclusions []string, intrusive, intrusiveAllowed bool) (string, bool) {
	if intrusive && !intrusiveAllowed {
		return "intrusive check requested but intrusive actions are disallowed", false
	}
	for _, target := range targets {
		t := strings.ToLower(strings.TrimSpace(target))
		if t == "" {
			return "empty target entry", false
		}
		for _, ex := range exclusions {
			e := strings.ToLower(strings.TrimSpace(ex))
			if e != "" && (t == e || strings.Contains(t, e)) {
				return "target is excluded: " + target, false
			}
		}
		matched := false
		for _, sc := range inScope {
			s := strings.ToLower(strings.TrimSpace(sc))
			if s == "" {
				continue
			}
			if t == s || strings.HasSuffix(t, "."+s) || strings.Contains(t, s) {
				matched = true
				break
			}
		}
		if !matched {
			return "target is outside declared scope: " + target, false
		}
	}
	return "all targets are inside scope", true
}
