package agent

import "strings"

// ResolveModelChain builds an ordered, deduplicated model escalation chain.
// Inspired by doomsday's per-level model fallback chain: an explicit list wins;
// otherwise primary and fallback form a short chain so existing single-model
// configurations keep their exact behavior.
func ResolveModelChain(configured []string, primary, fallback string) []string {
	if chain := dedupModelNames(configured); len(chain) > 0 {
		return chain
	}
	return dedupModelNames([]string{primary, fallback})
}

// PickModelForAttempt selects the model for a 0-based retry count. Retry 0 uses
// the primary model; each subsequent retry escalates to the next entry in the
// chain, saturating at the last entry.
func PickModelForAttempt(chain []string, retryCount int) string {
	if len(chain) == 0 {
		return ""
	}
	i := retryCount
	if i < 0 {
		i = 0
	}
	if i >= len(chain) {
		i = len(chain) - 1
	}
	return chain[i]
}

// NextEscalatedModel returns the model selected for nextRetry and whether that
// retry actually escalates to a different model from the previous attempt.
func NextEscalatedModel(chain []string, prevRetry int) (model string, escalated bool) {
	if len(chain) == 0 {
		return "", false
	}
	prev := PickModelForAttempt(chain, prevRetry)
	next := PickModelForAttempt(chain, prevRetry+1)
	return next, next != "" && next != prev
}

func dedupModelNames(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}
