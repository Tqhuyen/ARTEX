package agent

import (
	"strings"
	"testing"
)

func TestBuildKnowledgePacketDeterministicAndDedup(t *testing.T) {
	in1 := KnowledgePacketInput{
		TaskID: 42,
		Intents: []PacketIntent{
			{ID: 2, State: "done", Summary: "Enumerate admin endpoints"},
			{ID: 1, State: "blocked", Summary: "Test SQLi on login"},
			{ID: 2, State: "done", Summary: "Duplicate intent"},
		},
		Findings: []PacketItem{
			{ID: 10, Kind: "finding", Summary: "Reflected XSS on /search"},
			{ID: 11, Kind: "finding", Summary: "  reflected   xss on /search "},
		},
		Facts: []PacketItem{
			{ID: 20, Kind: "fact", Summary: "Server runs nginx"},
		},
		NegativeResults: []PacketNegative{
			{IntentID: 1, Claim: "POST /login vulnerable to SQLi", Evidence: "Parameterized query", ExchangeIDs: []string{"1700000000-0001"}},
			{IntentID: 3, Claim: "  post /login vulnerable to sqli ", Evidence: "duplicate"},
		},
		AdjacentPivots: []PacketPivot{
			{IntentID: 2, Pivot: "Check /api/v2/admin export", Reason: "Discovered in JS bundle"},
		},
	}

	in2 := KnowledgePacketInput{
		TaskID:          42,
		Intents:         []PacketIntent{in1.Intents[1], in1.Intents[0]},
		Findings:        []PacketItem{in1.Findings[1], in1.Findings[0]},
		Facts:           in1.Facts,
		NegativeResults: []PacketNegative{in1.NegativeResults[1], in1.NegativeResults[0]},
		AdjacentPivots:  in1.AdjacentPivots,
	}

	p1 := BuildKnowledgePacket(in1)
	p2 := BuildKnowledgePacket(in2)

	if p1.Stats.Intents != 2 || p1.Stats.Findings != 1 || p1.Stats.NegativeResults != 1 || p1.Stats.AdjacentPivots != 1 {
		t.Fatalf("unexpected dedup stats: %+v", p1.Stats)
	}
	if p1.WorkTreeHash == "" || p1.WorkTreeHash != p2.WorkTreeHash {
		t.Fatalf("expected identical non-empty WorkTreeHash, got %q vs %q", p1.WorkTreeHash, p2.WorkTreeHash)
	}
	if !p1.HasActionableRollup() {
		t.Fatalf("expected actionable rollup")
	}

	formatted := formatKnowledgePacket(p1)
	if !strings.Contains(formatted, "Falsified claims") || !strings.Contains(formatted, "POST /login vulnerable to SQLi") {
		t.Fatalf("formatted packet missing falsified claim: %s", formatted)
	}
	if !strings.Contains(formatted, "Adjacent pivots") || !strings.Contains(formatted, "/api/v2/admin export") {
		t.Fatalf("formatted packet missing adjacent pivot: %s", formatted)
	}
}

func TestBuildKnowledgePacketTruncation(t *testing.T) {
	p := BuildKnowledgePacket(KnowledgePacketInput{
		TaskID: 7,
		NegativeResults: []PacketNegative{
			{IntentID: 1, Claim: "claim a"},
			{IntentID: 2, Claim: "claim b"},
			{IntentID: 3, Claim: "claim c"},
		},
		MaxItems: 2,
	})
	if len(p.NegativeResults) != 2 || !p.Stats.Truncated {
		t.Fatalf("expected truncation to 2 items, got len=%d truncated=%v", len(p.NegativeResults), p.Stats.Truncated)
	}
}
