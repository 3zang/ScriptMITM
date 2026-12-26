package web

import "testing"

func TestSettingsStoreDefaultsToInferDomain(t *testing.T) {
	store, err := newSettingsStore(t.TempDir())
	if err != nil {
		t.Fatalf("newSettingsStore: %v", err)
	}
	if !store.Get().InferDomain {
		t.Fatal("inferDomain should default to true")
	}
}

func TestSettingsStorePersistsInferDomain(t *testing.T) {
	dir := t.TempDir()
	store, err := newSettingsStore(dir)
	if err != nil {
		t.Fatalf("newSettingsStore: %v", err)
	}
	updated, err := store.SetInferDomain(false)
	if err != nil {
		t.Fatalf("SetInferDomain: %v", err)
	}
	if updated.InferDomain {
		t.Fatal("SetInferDomain(false) returned true")
	}
	reloaded, err := newSettingsStore(dir)
	if err != nil {
		t.Fatalf("reload settings: %v", err)
	}
	if reloaded.Get().InferDomain {
		t.Fatal("inferDomain was not persisted")
	}
}
