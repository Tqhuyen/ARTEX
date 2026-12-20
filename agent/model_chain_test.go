package agent

import "testing"

func TestResolveAndPickModelChain(t *testing.T) {
	chain := ResolveModelChain([]string{" fast-a ", "fast-a", "mid-b", "", "strong-c"}, "ignored", "fallback")
	if len(chain) != 3 || chain[0] != "fast-a" || chain[1] != "mid-b" || chain[2] != "strong-c" {
		t.Fatalf("unexpected resolved chain: %v", chain)
	}

	if got := PickModelForAttempt(chain, -1); got != "fast-a" {
		t.Fatalf("negative retry got %q, want fast-a", got)
	}
	if got := PickModelForAttempt(chain, 0); got != "fast-a" {
		t.Fatalf("retry 0 got %q, want fast-a", got)
	}
	if got := PickModelForAttempt(chain, 1); got != "mid-b" {
		t.Fatalf("retry 1 got %q, want mid-b", got)
	}
	if got := PickModelForAttempt(chain, 5); got != "strong-c" {
		t.Fatalf("saturated retry got %q, want strong-c", got)
	}

	next, escalated := NextEscalatedModel(chain, 0)
	if !escalated || next != "mid-b" {
		t.Fatalf("expected escalation to mid-b, got %q (%v)", next, escalated)
	}
	next, escalated = NextEscalatedModel(chain, 2)
	if escalated || next != "strong-c" {
		t.Fatalf("expected saturation at strong-c, got %q (%v)", next, escalated)
	}

	fallback := ResolveModelChain(nil, "primary", "backup")
	if len(fallback) != 2 || fallback[0] != "primary" || fallback[1] != "backup" {
		t.Fatalf("unexpected fallback chain: %v", fallback)
	}
}
