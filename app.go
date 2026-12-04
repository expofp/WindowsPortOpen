package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// App holds the trusted list and keeps the firewall rule in sync with it.
type App struct {
	Dir       string
	Cfg       *Config
	State     *State
	FW        Firewall
	Log       *log.Logger
	Now       func() time.Time
	FailDelay time.Duration // pause after a wrong password

	host    string
	limiter *Limiter

	mu        sync.Mutex
	applied   []string
	appliedOK bool

	srv      *http.Server
	redirSrv *http.Server
	ln       net.Listener
	stop     chan struct{}
	done     chan struct{}
}

func NewApp(dir string, cfg *Config, st *State, fw Firewall, logger *log.Logger) *App {
	host, _ := os.Hostname()
	return &App{
		Dir: dir, Cfg: cfg, State: st, FW: fw, Log: logger,
		Now:       time.Now,
		FailDelay: 500 * time.Millisecond,
		host:      host,
		limiter:   NewLimiter(cfg.MaxFailures, time.Duration(cfg.LockoutMinutes)*time.Minute),
	}
}

// LoadApp reads config.json and state.json from dir.
func LoadApp(dir string, logger *log.Logger) (*App, error) {
	cfg, err := LoadConfig(filepath.Join(dir, configFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s not found in %s: run \"WindowsPortOpen.exe install\" first", configFile, dir)
	}
	if err != nil {
		return nil, err
	}
	st, err := LoadState(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, err
	}
	return NewApp(dir, cfg, st, newFirewall(logger), logger), nil
}

func (a *App) statePath() string { return filepath.Join(a.Dir, stateFile) }

func (a *App) saveLocked() {
	if err := a.State.Save(a.statePath()); err != nil {
		a.Log.Printf("ERROR: saving %s: %v", stateFile, err)
	}
}

func (a *App) SaveState() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saveLocked()
}

// Init adopts addresses already present in the firewall rule (e.g. added by
// hand before the app was installed), drops expired entries and writes the
// rule. Firewall errors are logged; the sweeper retries every minute.
func (a *App) Init() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	changed := false

	addrs, enabled, exists, err := a.FW.TrustedAddresses(a.Cfg.RuleName)
	switch {
	case err != nil:
		a.Log.Printf("ERROR: reading firewall rule %q: %v", a.Cfg.RuleName, err)
	case exists && enabled:
		for _, raw := range addrs {
			addr := normalizeFirewallAddress(raw)
			if strings.EqualFold(addr, "Any") || addr == "*" {
				a.Log.Printf("WARNING: rule %q allowed ANY address; it is now limited to the trusted list", a.Cfg.RuleName)
				continue
			}
			if a.State.find(addr) >= 0 {
				continue
			}
			a.State.Entries = append(a.State.Entries, Entry{Address: addr, Added: now, By: "imported from existing firewall rule"})
			a.Log.Printf("IMPORTED %s from existing rule %q (permanent)", addr, a.Cfg.RuleName)
			changed = true
		}
	}
	for _, e := range a.State.RemoveExpired(now) {
		a.Log.Printf("EXPIRED %s (was allowed %s by %s)", e.Address, describeExpiry(e), e.By)
		changed = true
	}
	if changed {
		a.saveLocked()
	}
	a.syncLocked(true)
}

func (a *App) syncLocked(force bool) error {
	want := a.State.Active(a.Now())
	if !force && a.appliedOK && slices.Equal(want, a.applied) {
		return nil
	}
	if err := a.FW.SyncTrusted(a.Cfg.RuleName, want); err != nil {
		a.appliedOK = false
		a.Log.Printf("ERROR: updating firewall rule %q: %v", a.Cfg.RuleName, err)
		return err
	}
	a.applied, a.appliedOK = want, true
	if len(want) == 0 {
		a.Log.Printf("firewall rule %q: no trusted addresses, rule disabled", a.Cfg.RuleName)
	} else {
		a.Log.Printf("firewall rule %q: %d trusted address(es): %s", a.Cfg.RuleName, len(want), strings.Join(want, ", "))
	}
	return nil
}

// SyncOK reports whether the last firewall update succeeded.
func (a *App) SyncOK() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appliedOK
}

// Allow adds (or renews) addr. addr must already be normalized.
func (a *App) Allow(addr string, exp ExpiryOption, by string) (Entry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	e := Entry{Address: addr, Added: now, By: by}
	if exp.Duration > 0 {
		t := now.Add(exp.Duration)
		e.Expires = &t
	}
	old := slices.Clone(a.State.Entries)
	if i := a.State.find(addr); i >= 0 {
		a.State.Entries[i] = e
	} else {
		a.State.Entries = append(a.State.Entries, e)
	}
	if err := a.syncLocked(false); err != nil {
		a.State.Entries = old
		return Entry{}, err
	}
	a.saveLocked()
	a.Log.Printf("ALLOW %s %s (by %s)", addr, describeExpiry(e), by)
	return e, nil
}

// Disallow removes addr; it reports whether it was in the list.
func (a *App) Disallow(addr, by string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := a.State.find(addr)
	if i < 0 {
		return false, nil
	}
	old := slices.Clone(a.State.Entries)
	a.State.Entries = slices.Delete(a.State.Entries, i, i+1)
	if err := a.syncLocked(false); err != nil {
		a.State.Entries = old
		return false, err
	}
	a.saveLocked()
	a.Log.Printf("DISALLOW %s (by %s)", addr, by)
	return true, nil
}

func (a *App) Lookup(addr string) (Entry, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i := a.State.find(addr); i >= 0 && !a.State.Entries[i].Expired(a.Now()) {
		return a.State.Entries[i], true
	}
	return Entry{}, false
}

// Sweep removes expired entries and retries a failed firewall update.
func (a *App) Sweep() {
	a.mu.Lock()
	defer a.mu.Unlock()
	removed := a.State.RemoveExpired(a.Now())
	for _, e := range removed {
		a.Log.Printf("EXPIRED %s (was allowed %s by %s)", e.Address, describeExpiry(e), e.By)
	}
	if len(removed) > 0 {
		a.saveLocked()
	}
	a.syncLocked(false)
}

// Start opens the port in the firewall, syncs the rule and serves the page.
func (a *App) Start() error {
	a.Log.Printf("WindowsPortOpen %s starting: dir=%s port=%d path=%s rule=%q", version, a.Dir, a.Cfg.Port, a.Cfg.Path, a.Cfg.RuleName)
	if a.Cfg.PasswordHash == "" {
		a.Log.Printf("WARNING: no password set; every request will be refused. Run: WindowsPortOpen.exe passwd")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", a.Cfg.Port))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", a.Cfg.Port, err)
	}
	if err := a.FW.EnsureListenerRule(a.Cfg.Port); err != nil {
		a.Log.Printf("ERROR: opening TCP %d in the firewall (rule %q): %v", a.Cfg.Port, listenerRuleName, err)
	} else {
		a.Log.Printf("firewall rule %q: inbound TCP %d open for the web page", listenerRuleName, a.Cfg.Port)
	}
	a.Init()

	newServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          log.New(quietWriter{a.Log.Writer()}, a.Log.Prefix(), a.Log.Flags()),
		}
	}
	serve := func(name string, run func() error) {
		go func() {
			if err := run(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.Log.Printf("FATAL: %s stopped: %v", name, err)
				os.Exit(1) // the service is set to restart on failure
			}
		}()
	}
	a.ln = ln
	a.srv = newServer(a.Handler())
	if a.Cfg.HTTPS {
		cert, fp, created, err := ensureCert(a.Dir)
		if err != nil {
			ln.Close()
			return fmt.Errorf("TLS certificate: %w", err)
		}
		if created {
			a.Log.Printf("created a new self-signed certificate (%s, %s)", certFile, keyFile)
		}
		a.Log.Printf("certificate SHA-256 fingerprint: %s", fp)
		split := newSplitListener(ln)
		a.srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		a.redirSrv = newServer(http.HandlerFunc(redirectToHTTPS))
		serve("web server", func() error { return a.srv.ServeTLS(split.tls, "", "") })
		serve("http redirect", func() error { return a.redirSrv.Serve(split.http) })
	} else {
		serve("web server", func() error { return a.srv.Serve(ln) })
	}
	a.stop, a.done = make(chan struct{}), make(chan struct{})
	go a.sweepLoop()
	a.Log.Printf("listening on %s://*:%d%s", a.Cfg.Scheme(), a.Cfg.Port, a.Cfg.Path)
	return nil
}

func (a *App) sweepLoop() {
	defer close(a.done)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-t.C:
			a.Sweep()
		}
	}
}

func (a *App) Stop() {
	a.Log.Printf("stopping")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if a.srv != nil {
		_ = a.srv.Shutdown(ctx)
	}
	if a.redirSrv != nil {
		_ = a.redirSrv.Shutdown(ctx)
	}
	if a.ln != nil {
		a.ln.Close()
	}
	if a.stop != nil {
		close(a.stop)
		<-a.done
	}
	a.Log.Printf("stopped")
}
