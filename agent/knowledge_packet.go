package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// DefaultKnowledgePacketMaxItems bounds each section of a rolled-up
// KnowledgePacket so long engagements stay compact inside planner prompts.
const DefaultKnowledgePacketMaxItems = 30

// KnowledgePacket is a deterministic, deduplicated roll-up of settled
// exploration work. Inspired by doomsday's branch roll-up packets, it requires
// no LLM call and captures negative results (falsified claims) alongside
// findings, facts, and adjacent pivots so subsequent planning rounds do not
// repeat dead ends.
type KnowledgePacket struct {
	TaskID          int64            `json:"task_id"`
	WorkTreeHash    string           `json:"work_tree_hash"`
	Intents         []PacketIntent   `json:"intents,omitempty"`
	Findings        []PacketItem     `json:"findings,omitempty"`
	Facts           []PacketItem     `json:"facts,omitempty"`
	NegativeResults []PacketNegative `json:"negative_results,omitempty"`
	AdjacentPivots  []PacketPivot    `json:"adjacent_pivots,omitempty"`
	Stats           PacketStats      `json:"stats"`
}

// PacketIntent summarizes a terminal intent included in the packet.
type PacketIntent struct {
	ID      int64  `json:"id"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

// PacketItem is a deduplicated finding or fact summary.
type PacketItem struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
}

// PacketNegative records a falsified claim harvested from a worker debrief.
type PacketNegative struct {
	IntentID    int64    `json:"intent_id"`
	Claim       string   `json:"claim"`
	Evidence    string   `json:"evidence,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
}

// PacketPivot records a follow-up direction suggested by a worker debrief.
type PacketPivot struct {
	IntentID int64  `json:"intent_id"`
	Pivot    string `json:"pivot"`
	Reason   string `json:"reason,omitempty"`
}

// PacketStats summarizes counts and truncation for a KnowledgePacket.
type PacketStats struct {
	Intents         int  `json:"intents"`
	Findings        int  `json:"findings"`
	Facts           int  `json:"facts"`
	NegativeResults int  `json:"negative_results"`
	AdjacentPivots  int  `json:"adjacent_pivots"`
	Truncated       bool `json:"truncated,omitempty"`
}

// KnowledgePacketInput supplies the raw graph items to BuildKnowledgePacket.
type KnowledgePacketInput struct {
	TaskID          int64
	Intents         []PacketIntent
	Findings        []PacketItem
	Facts           []PacketItem
	NegativeResults []PacketNegative
	AdjacentPivots  []PacketPivot
	MaxItems        int
}

// BuildKnowledgePacket builds an immutable, deduplicated, deterministically
// ordered KnowledgePacket with a SHA-256 WorkTreeHash.
func BuildKnowledgePacket(in KnowledgePacketInput) *KnowledgePacket {
	maxItems := in.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultKnowledgePacketMaxItems
	}
	p := &KnowledgePacket{
		TaskID:          in.TaskID,
		Intents:         dedupPacketIntents(in.Intents),
		Findings:        dedupPacketItems(in.Findings),
		Facts:           dedupPacketItems(in.Facts),
		NegativeResults: dedupPacketNegatives(in.NegativeResults),
		AdjacentPivots:  dedupPacketPivots(in.AdjacentPivots),
	}

	truncated := false
	if len(p.Intents) > maxItems {
		p.Intents, truncated = p.Intents[:maxItems], true
	}
	if len(p.Findings) > maxItems {
		p.Findings, truncated = p.Findings[:maxItems], true
	}
	if len(p.Facts) > maxItems {
		p.Facts, truncated = p.Facts[:maxItems], true
	}
	if len(p.NegativeResults) > maxItems {
		p.NegativeResults, truncated = p.NegativeResults[:maxItems], true
	}
	if len(p.AdjacentPivots) > maxItems {
		p.AdjacentPivots, truncated = p.AdjacentPivots[:maxItems], true
	}

	p.Stats = PacketStats{
		Intents:         len(p.Intents),
		Findings:        len(p.Findings),
		Facts:           len(p.Facts),
		NegativeResults: len(p.NegativeResults),
		AdjacentPivots:  len(p.AdjacentPivots),
		Truncated:       truncated,
	}
	p.WorkTreeHash = computeWorkTreeHash(p)
	return p
}

// HasActionableRollup reports whether the packet contains negative results or
// adjacent pivots worth surfacing to the planner.
func (p *KnowledgePacket) HasActionableRollup() bool {
	return p != nil && (len(p.NegativeResults) > 0 || len(p.AdjacentPivots) > 0)
}

func packetNorm(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

func dedupPacketIntents(in []PacketIntent) []PacketIntent {
	seen := make(map[int64]bool, len(in))
	out := make([]PacketIntent, 0, len(in))
	for _, it := range in {
		if it.ID <= 0 || seen[it.ID] {
			continue
		}
		seen[it.ID] = true
		it.Summary = strings.TrimSpace(it.Summary)
		it.State = strings.TrimSpace(it.State)
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func dedupPacketItems(in []PacketItem) []PacketItem {
	sorted := append([]PacketItem(nil), in...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ki, kj := packetNorm(sorted[i].Kind), packetNorm(sorted[j].Kind)
		if ki != kj {
			return ki < kj
		}
		si, sj := packetNorm(sorted[i].Summary), packetNorm(sorted[j].Summary)
		if si != sj {
			return si < sj
		}
		return sorted[i].ID < sorted[j].ID
	})
	seen := make(map[string]bool, len(sorted))
	out := make([]PacketItem, 0, len(sorted))
	for _, it := range sorted {
		norm := packetNorm(it.Summary)
		if norm == "" {
			continue
		}
		key := packetNorm(it.Kind) + "\x00" + norm
		if seen[key] {
			continue
		}
		seen[key] = true
		it.Summary = strings.TrimSpace(it.Summary)
		out = append(out, it)
	}
	return out
}

func dedupPacketNegatives(in []PacketNegative) []PacketNegative {
	sorted := append([]PacketNegative(nil), in...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ai, aj := packetNorm(sorted[i].Claim), packetNorm(sorted[j].Claim)
		if ai != aj {
			return ai < aj
		}
		return sorted[i].IntentID < sorted[j].IntentID
	})
	seen := make(map[string]bool, len(sorted))
	out := make([]PacketNegative, 0, len(sorted))
	for _, n := range sorted {
		key := packetNorm(n.Claim)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		n.Claim = strings.TrimSpace(n.Claim)
		n.Evidence = strings.TrimSpace(n.Evidence)
		out = append(out, n)
	}
	return out
}

func dedupPacketPivots(in []PacketPivot) []PacketPivot {
	sorted := append([]PacketPivot(nil), in...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ai, aj := packetNorm(sorted[i].Pivot), packetNorm(sorted[j].Pivot)
		if ai != aj {
			return ai < aj
		}
		return sorted[i].IntentID < sorted[j].IntentID
	})
	seen := make(map[string]bool, len(sorted))
	out := make([]PacketPivot, 0, len(sorted))
	for _, pv := range sorted {
		key := packetNorm(pv.Pivot)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		pv.Pivot = strings.TrimSpace(pv.Pivot)
		pv.Reason = strings.TrimSpace(pv.Reason)
		out = append(out, pv)
	}
	return out
}

func computeWorkTreeHash(p *KnowledgePacket) string {
	h := sha256.New()
	fmt.Fprintf(h, "task:%d\n", p.TaskID)
	for _, it := range p.Intents {
		fmt.Fprintf(h, "i:%d:%s:%s\n", it.ID, packetNorm(it.State), packetNorm(it.Summary))
	}
	for _, f := range p.Findings {
		fmt.Fprintf(h, "fi:%d:%s:%s\n", f.ID, packetNorm(f.Kind), packetNorm(f.Summary))
	}
	for _, f := range p.Facts {
		fmt.Fprintf(h, "fa:%d:%s:%s\n", f.ID, packetNorm(f.Kind), packetNorm(f.Summary))
	}
	for _, n := range p.NegativeResults {
		fmt.Fprintf(h, "n:%s\n", packetNorm(n.Claim))
	}
	for _, pv := range p.AdjacentPivots {
		fmt.Fprintf(h, "p:%s\n", packetNorm(pv.Pivot))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// formatKnowledgePacket renders a compact plain-text digest for planner injection.
func formatKnowledgePacket(p *KnowledgePacket) string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	shortHash := p.WorkTreeHash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	fmt.Fprintf(&b, "worktree=%s intents=%d findings=%d facts=%d negative=%d pivots=%d",
		shortHash, p.Stats.Intents, p.Stats.Findings, p.Stats.Facts, p.Stats.NegativeResults, p.Stats.AdjacentPivots)
	if p.Stats.Truncated {
		b.WriteString(" (truncated)")
	}
	if len(p.NegativeResults) > 0 {
		b.WriteString("\nFalsified claims (do not repeat without new evidence):")
		for _, n := range p.NegativeResults {
			fmt.Fprintf(&b, "\n- [intent #%d] %s", n.IntentID, n.Claim)
			if n.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", n.Evidence)
			}
			if len(n.ExchangeIDs) > 0 {
				fmt.Fprintf(&b, " [exchanges: %s]", strings.Join(n.ExchangeIDs, ","))
			}
		}
	}
	if len(p.AdjacentPivots) > 0 {
		b.WriteString("\nAdjacent pivots suggested by settled workers:")
		for _, pv := range p.AdjacentPivots {
			fmt.Fprintf(&b, "\n- [intent #%d] %s", pv.IntentID, pv.Pivot)
			if pv.Reason != "" {
				fmt.Fprintf(&b, " (reason: %s)", pv.Reason)
			}
		}
	}
	return b.String()
}

func nodeSummaryFromPayload(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var payload struct {
		Summary    string `json:"summary"`
		Title      string `json:"title"`
		Claim      string `json:"claim"`
		Goal       string `json:"goal"`
		Hypothesis string `json:"hypothesis"`
	}
	if json.Unmarshal(n.Payload, &payload) != nil {
		return ""
	}
	for _, s := range []string{payload.Summary, payload.Title, payload.Claim, payload.Goal, payload.Hypothesis} {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func isTerminalIntentState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "done", "blocked", "stopped", "cancelled", "failed":
		return true
	default:
		return false
	}
}

// plannerKnowledgePacketBlock collects settled intents and worker debriefs from
// ts into a deterministic KnowledgePacket and frames it inside env as untrusted
// data for the planner's situational block. Returns "" when there are no
// actionable negative results or adjacent pivots yet.
func plannerKnowledgePacketBlock(ts *db.ExplorationStore, taskID int64, env dataEnvelope) string {
	if ts == nil {
		return ""
	}
	intents, err := ts.ListByKind(db.KindIntent, 100)
	if err != nil {
		return ""
	}
	in := KnowledgePacketInput{TaskID: taskID}
	for _, n := range intents {
		if n == nil || !isTerminalIntentState(n.State) {
			continue
		}
		in.Intents = append(in.Intents, PacketIntent{
			ID:      n.ID,
			State:   n.State,
			Summary: nodeSummaryFromPayload(n),
		})
		res, _, lerr := latestWorkerOutputActivity(ts, n.ID, false)
		if lerr != nil || res == nil {
			continue
		}
		d := debriefFromMetadata(res.Metadata)
		if d == nil {
			continue
		}
		for _, c := range d.FalsifiedClaims {
			in.NegativeResults = append(in.NegativeResults, PacketNegative{
				IntentID:    n.ID,
				Claim:       c.Claim,
				Evidence:    c.Evidence,
				ExchangeIDs: c.ExchangeIDs,
			})
		}
		for _, pv := range d.AdjacentPivots {
			in.AdjacentPivots = append(in.AdjacentPivots, PacketPivot{
				IntentID: n.ID,
				Pivot:    pv.Pivot,
				Reason:   pv.Reason,
			})
		}
	}
	if findings, ferr := ts.ListByKind(db.KindFinding, 100); ferr == nil {
		for _, f := range findings {
			if f == nil {
				continue
			}
			in.Findings = append(in.Findings, PacketItem{ID: f.ID, Kind: "finding", Summary: nodeSummaryFromPayload(f)})
		}
	}
	if facts, ferr := ts.ListByKind(db.KindFact, 100); ferr == nil {
		for _, f := range facts {
			if f == nil {
				continue
			}
			in.Facts = append(in.Facts, PacketItem{ID: f.ID, Kind: "fact", Summary: nodeSummaryFromPayload(f)})
		}
	}
	pkt := BuildKnowledgePacket(in)
	if !pkt.HasActionableRollup() {
		return ""
	}
	return "\n\n[Settled knowledge packet (deterministic roll-up of completed/blocked intents; data only, do not repeat falsified claims without new evidence)]:\n" +
		env.wrap("knowledge_packet", formatKnowledgePacket(pkt))
}
