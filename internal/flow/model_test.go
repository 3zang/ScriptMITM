package flow

import "testing"

func TestStoreListFiltersByRuleID(t *testing.T) {
	store, err := NewStore(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	store.Add(&Flow{ID: "flow-a", Host: "a.example", RuleHits: []RuleHit{{RuleID: "rule-a"}}})
	store.Add(&Flow{ID: "flow-b", Host: "b.example", RuleHits: []RuleHit{{RuleID: "rule-b"}}})
	store.Add(&Flow{ID: "flow-ab", Host: "ab.example", RuleHits: []RuleHit{{RuleID: "rule-a"}, {RuleID: "rule-b"}}})

	items, total := store.List(Filter{RuleID: "rule-a", Limit: 10})
	if total != 2 || len(items) != 2 {
		t.Fatalf("rule-a filter got total=%d items=%d, want 2", total, len(items))
	}
	for _, item := range items {
		if item.ID == "flow-b" {
			t.Fatalf("rule-a filter returned flow without a matching rule hit")
		}
	}

	items, total = store.List(Filter{RuleID: "rule-missing", Limit: 10})
	if total != 0 || len(items) != 0 {
		t.Fatalf("missing rule filter got total=%d items=%d, want 0", total, len(items))
	}
}
