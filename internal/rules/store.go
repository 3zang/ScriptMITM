package rules

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Store struct {
	mu             sync.RWMutex
	path           string
	rules          []Rule
	defaultTimeout time.Duration
	maxTimeout     time.Duration
}

func NewStore(dataDir string, defaultTimeout, maxTimeout time.Duration) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		path:           filepath.Join(dataDir, "rules.json"),
		defaultTimeout: defaultTimeout,
		maxTimeout:     maxTimeout,
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	var loaded []Rule
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("parse rules.json: %w", err)
	}
	for i := range loaded {
		loaded[i].Normalize()
		if err := loaded[i].Validate(s.defaultTimeout, s.maxTimeout); err != nil {
			return fmt.Errorf("rules.json[%d] (%s): %w", i, loaded[i].ID, err)
		}
		if loaded[i].ID == "" {
			loaded[i].ID = newRuleID()
		}
	}
	s.rules = sortRules(loaded)
	return nil
}

func (s *Store) List() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRules(s.rules)
}

func (s *Store) Enabled() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, 0, len(s.rules))
	for _, rule := range s.rules {
		if rule.Enabled {
			out = append(out, cloneRule(rule))
		}
	}
	return out
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

func (s *Store) Get(id string) (Rule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rule := range s.rules {
		if rule.ID == id {
			return cloneRule(rule), true
		}
	}
	return Rule{}, false
}

func (s *Store) Upsert(rule Rule) (Rule, error) {
	rule.Normalize()
	if rule.ID == "" {
		rule.ID = newRuleID()
	}
	if err := rule.Validate(s.defaultTimeout, s.maxTimeout); err != nil {
		return Rule{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	previous := cloneRules(s.rules)
	next := cloneRules(s.rules)
	found := false
	for i := range next {
		if next[i].ID == rule.ID {
			rule.CreatedAt = next[i].CreatedAt
			rule.UpdatedAt = now
			next[i] = cloneRule(rule)
			found = true
			break
		}
	}
	if !found {
		rule.CreatedAt = now
		rule.UpdatedAt = now
		next = append(next, cloneRule(rule))
	}
	next = sortRules(next)
	if err := s.saveLocked(next); err != nil {
		s.rules = previous
		return Rule{}, err
	}
	s.rules = next
	return cloneRule(rule), nil
}

func (s *Store) Delete(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := cloneRules(s.rules)
	next := make([]Rule, 0, len(s.rules))
	found := false
	for _, rule := range s.rules {
		if rule.ID == id {
			found = true
			continue
		}
		next = append(next, cloneRule(rule))
	}
	if !found {
		return false, nil
	}
	if err := s.saveLocked(next); err != nil {
		s.rules = previous
		return false, err
	}
	s.rules = next
	return true, nil
}

func (s *Store) saveLocked(items []Rule) error {
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(s.path, data, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rules-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Windows does not always replace an existing file with Rename.
		if removeErr := os.Remove(path); removeErr == nil {
			if retryErr := os.Rename(tmpName, path); retryErr == nil {
				return nil
			}
		}
		return err
	}
	return nil
}

func sortRules(items []Rule) []Rule {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		return items[i].UpdatedAt.After(items[j].UpdatedAt)
	})
	return items
}

func cloneRules(items []Rule) []Rule {
	out := make([]Rule, len(items))
	for i, rule := range items {
		out[i] = cloneRule(rule)
	}
	return out
}

func cloneRule(rule Rule) Rule {
	out := rule
	out.Match.Methods = append([]string(nil), rule.Match.Methods...)
	out.Match.ClientCIDRs = append([]string(nil), rule.Match.ClientCIDRs...)
	return out
}

func newRuleID() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("rule-%d", time.Now().UnixNano())
	}
	return "rule-" + hex.EncodeToString(buf)
}
