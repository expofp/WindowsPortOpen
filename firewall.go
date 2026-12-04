package main

import (
	"fmt"
	"log"
	"slices"
	"sync"
)

const (
	ruleGroup        = "WindowsPortOpen"
	listenerRuleName = "WindowsPortOpen-HTTP"
)

// Firewall is the part of Windows Firewall the app touches.
type Firewall interface {
	// SyncTrusted makes the inbound allow rule `rule` (all protocols, all
	// ports) allow exactly addrs. With no addresses the rule is disabled:
	// an empty remote-address list would mean "any address".
	SyncTrusted(rule string, addrs []string) error
	// TrustedAddresses reports the rule's current remote addresses.
	TrustedAddresses(rule string) (addrs []string, enabled, exists bool, err error)
	// EnsureListenerRule opens inbound TCP `port` (the web page) to everyone.
	EnsureListenerRule(port int) error
	// RemoveRule deletes a rule by name; a missing rule is not an error.
	RemoveRule(rule string) error
}

// FakeFirewall is used by tests and when running on a non-Windows machine.
type FakeFirewall struct {
	mu    sync.Mutex
	Rules map[string]*FakeRule
	Log   *log.Logger
	Err   error // returned by every call when set
	Syncs int
}

type FakeRule struct {
	Addrs   []string
	Enabled bool
	Port    int
}

func NewFakeFirewall(l *log.Logger) *FakeFirewall {
	return &FakeFirewall{Rules: map[string]*FakeRule{}, Log: l}
}

func (f *FakeFirewall) logf(format string, args ...any) {
	if f.Log != nil {
		f.Log.Printf("[fake firewall] "+format, args...)
	}
}

func (f *FakeFirewall) SyncTrusted(rule string, addrs []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	f.Syncs++
	f.Rules[rule] = &FakeRule{Addrs: slices.Clone(addrs), Enabled: len(addrs) > 0}
	f.logf("rule %s -> %v (enabled=%v)", rule, addrs, len(addrs) > 0)
	return nil
}

func (f *FakeFirewall) TrustedAddresses(rule string) ([]string, bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return nil, false, false, f.Err
	}
	r, ok := f.Rules[rule]
	if !ok {
		return nil, false, false, nil
	}
	return slices.Clone(r.Addrs), r.Enabled, true, nil
}

func (f *FakeFirewall) EnsureListenerRule(port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	f.Rules[listenerRuleName] = &FakeRule{Enabled: true, Port: port}
	f.logf("rule %s -> inbound TCP %d", listenerRuleName, port)
	return nil
}

func (f *FakeFirewall) RemoveRule(rule string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	delete(f.Rules, rule)
	f.logf("rule %s removed", rule)
	return nil
}

func (f *FakeFirewall) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprint(f.Rules)
}
