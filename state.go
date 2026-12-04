package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"time"
)

// Entry is one trusted address.
type Entry struct {
	Address string     `json:"address"`
	Added   time.Time  `json:"added"`
	Expires *time.Time `json:"expires"` // nil = permanent
	By      string     `json:"by,omitempty"`
}

func (e Entry) Expired(now time.Time) bool {
	return e.Expires != nil && !now.Before(*e.Expires)
}

// State lives in state.json next to the executable. It is the source of truth
// for the firewall rule: the rule's address list is rewritten from it.
type State struct {
	Entries []Entry `json:"entries"`
	// Inbound RDP rules disabled by "rdp-lockdown", re-enabled by "rdp-restore".
	DisabledRDPRules []string `json:"disabled_rdp_rules,omitempty"`
}

func LoadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

func (s *State) Save(path string) error {
	if s.Entries == nil {
		s.Entries = []Entry{}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'))
}

func (s *State) find(addr string) int {
	return slices.IndexFunc(s.Entries, func(e Entry) bool { return e.Address == addr })
}

// Active returns the sorted addresses that are not expired.
func (s *State) Active(now time.Time) []string {
	var out []string
	for _, e := range s.Entries {
		if !e.Expired(now) {
			out = append(out, e.Address)
		}
	}
	slices.Sort(out)
	return out
}

// RemoveExpired deletes expired entries and returns them.
func (s *State) RemoveExpired(now time.Time) []Entry {
	var removed []Entry
	kept := s.Entries[:0]
	for _, e := range s.Entries {
		if e.Expired(now) {
			removed = append(removed, e)
		} else {
			kept = append(kept, e)
		}
	}
	s.Entries = kept
	return removed
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func describeExpiry(e Entry) string {
	if e.Expires == nil {
		return "permanently"
	}
	return "until " + formatTime(*e.Expires)
}
