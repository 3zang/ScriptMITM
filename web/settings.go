package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Settings contains console preferences persisted under DATA_DIR.
type Settings struct {
	InferDomain bool `json:"inferDomain"`
}

type settingsStore struct {
	mu   sync.RWMutex
	path string
	data Settings
}

func defaultSettingsStore(dataDir string) *settingsStore {
	return &settingsStore{
		path: filepath.Join(dataDir, "settings.json"),
		data: Settings{InferDomain: true},
	}
}

func newSettingsStore(dataDir string) (*settingsStore, error) {
	s := defaultSettingsStore(dataDir)
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	if len(raw) == 0 {
		return s, nil
	}
	var payload struct {
		InferDomain *bool `json:"inferDomain"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("parse settings: %w", err)
	}
	if payload.InferDomain != nil {
		s.data.InferDomain = *payload.InferDomain
	}
	return s, nil
}

func (s *settingsStore) Get() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data
}

func (s *settingsStore) SetInferDomain(value bool) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.InferDomain = value
	if next == s.data {
		return next, nil
	}
	payload, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return s.data, err
	}
	payload = append(payload, '\n')
	if err := os.WriteFile(s.path, payload, 0o600); err != nil {
		return s.data, fmt.Errorf("write settings: %w", err)
	}
	s.data = next
	return s.data, nil
}
