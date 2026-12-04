package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAddress(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4":            "1.2.3.4",
		" 1.2.3.4 ":          "1.2.3.4",
		"1.2.3.4/32":         "1.2.3.4",
		"1.2.3.77/24":        "1.2.3.0/24",
		"::ffff:1.2.3.4":     "1.2.3.4",
		"2001:db8::1":        "2001:db8::1",
		"2001:db8:1:2::/64":  "2001:db8:1:2::/64",
		"10.0.0.5":           "10.0.0.5",
		"::ffff:1.2.3.0/120": "1.2.3.0/24",
	}
	for in, want := range ok {
		got, err := NormalizeAddress(in)
		if err != nil || got != want {
			t.Errorf("NormalizeAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "0.0.0.0", "0.0.0.0/0", "1.2.0.0/16", "127.0.0.1", "::1", "::", "224.0.0.1", "2001:db8::/32", "fe80::1%eth0", "1.2.3.4/33", "Any"} {
		if got, err := NormalizeAddress(in); err == nil {
			t.Errorf("NormalizeAddress(%q) = %q; want error", in, got)
		}
	}
}

func TestNormalizeFirewallAddress(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4":                  "1.2.3.4",
		"10.0.0.0/255.255.255.0":   "10.0.0.0/24",
		"10.0.0.7/255.255.255.255": "10.0.0.7",
		"2001:db8::/48":            "2001:db8::/48",
		"1.1.1.1-1.1.1.9":          "1.1.1.1-1.1.1.9",
		"LocalSubnet":              "LocalSubnet",
		"10.0.0.0/255.0.255.0":     "10.0.0.0/255.0.255.0", // non-contiguous mask: kept as-is
	}
	for in, want := range cases {
		if got := normalizeFirewallAddress(in); got != want {
			t.Errorf("normalizeFirewallAddress(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse") {
		t.Error("right password rejected")
	}
	if VerifyPassword(h, "wrong") || VerifyPassword("", "") || VerifyPassword("garbage", "x") {
		t.Error("wrong password accepted")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, configFile)
	c := DefaultConfig()
	c.Port = 30000
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(p)
	if err != nil || got.Port != 30000 || got.RuleName != "TRUSTED_IPS" || got.DefaultExpiry != "7d" {
		t.Fatalf("LoadConfig = %+v, %v", got, err)
	}
	bad := DefaultConfig()
	bad.DefaultExpiry = "2w"
	if err := bad.Save(p); err == nil {
		t.Error("invalid default_expiry accepted")
	}
}

type testEnv struct {
	app *App
	fw  *FakeFirewall
	now time.Time
	dir string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{fw: NewFakeFirewall(nil), now: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC), dir: t.TempDir()}
	cfg := DefaultConfig()
	var err error
	if cfg.PasswordHash, err = HashPassword("secret-pw"); err != nil {
		t.Fatal(err)
	}
	env.app = NewApp(env.dir, cfg, &State{}, env.fw, log.New(io.Discard, "", 0))
	env.app.Now = func() time.Time { return env.now }
	env.app.FailDelay = 0
	return env
}

func (e *testEnv) rule() *FakeRule { return e.fw.Rules["TRUSTED_IPS"] }

func TestAllowExpireDisallow(t *testing.T) {
	env := newTestEnv(t)
	a := env.app
	a.Init()
	if r := env.rule(); r == nil || r.Enabled {
		t.Fatalf("empty list must leave the rule disabled, got %+v", r)
	}
	week, _ := FindExpiry("7d")
	perm, _ := FindExpiry("permanent")
	if _, err := a.Allow("1.2.3.4", week, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allow("5.6.7.0/24", perm, "test"); err != nil {
		t.Fatal(err)
	}
	if r := env.rule(); !r.Enabled || !slices.Equal(r.Addrs, []string{"1.2.3.4", "5.6.7.0/24"}) {
		t.Fatalf("rule = %+v", r)
	}

	// Persisted.
	st, err := LoadState(filepath.Join(env.dir, stateFile))
	if err != nil || len(st.Entries) != 2 {
		t.Fatalf("state = %+v, %v", st, err)
	}

	// Renewing keeps one entry.
	if _, err := a.Allow("1.2.3.4", week, "again"); err != nil {
		t.Fatal(err)
	}
	if len(a.State.Entries) != 2 {
		t.Fatalf("renew duplicated the entry: %+v", a.State.Entries)
	}

	// After 8 days the 7-day entry is gone, the permanent one stays.
	env.now = env.now.Add(8 * 24 * time.Hour)
	a.Sweep()
	if r := env.rule(); !slices.Equal(r.Addrs, []string{"5.6.7.0/24"}) {
		t.Fatalf("after expiry rule = %+v", r)
	}

	removed, err := a.Disallow("5.6.7.0/24", "test")
	if err != nil || !removed {
		t.Fatalf("Disallow = %v, %v", removed, err)
	}
	if r := env.rule(); r.Enabled || len(r.Addrs) != 0 {
		t.Fatalf("last address removed: rule must be disabled, got %+v", r)
	}
	if removed, _ := a.Disallow("9.9.9.9", "test"); removed {
		t.Error("removing an unknown address reported success")
	}
}

func TestFirewallFailureRollsBack(t *testing.T) {
	env := newTestEnv(t)
	env.app.Init()
	env.fw.Err = errors.New("boom")
	week, _ := FindExpiry("7d")
	if _, err := env.app.Allow("1.2.3.4", week, "test"); err == nil {
		t.Fatal("expected error")
	}
	if len(env.app.State.Entries) != 0 {
		t.Fatal("state kept an address the firewall did not get")
	}
	// The sweeper retries once the firewall works again.
	env.fw.Err = nil
	env.app.Sweep()
	if !env.app.SyncOK() {
		t.Fatal("sweep did not resync")
	}
}

func TestInitImportsExistingRule(t *testing.T) {
	env := newTestEnv(t)
	env.fw.Rules["TRUSTED_IPS"] = &FakeRule{Enabled: true, Addrs: []string{"8.8.8.8", "10.0.0.0/255.255.255.0", "Any"}}
	env.app.Init()
	if got := env.app.State.Active(env.now); !slices.Equal(got, []string{"10.0.0.0/24", "8.8.8.8"}) {
		t.Fatalf("imported %v", got)
	}
	if r := env.rule(); !slices.Equal(r.Addrs, []string{"10.0.0.0/24", "8.8.8.8"}) {
		t.Fatalf("rule after import = %+v (Any must be dropped)", r)
	}

	// A disabled rule (empty list placeholder) is not imported.
	env2 := newTestEnv(t)
	env2.fw.Rules["TRUSTED_IPS"] = &FakeRule{Enabled: false, Addrs: []string{"127.0.0.1"}}
	env2.app.Init()
	if len(env2.app.State.Entries) != 0 {
		t.Fatalf("imported from a disabled rule: %+v", env2.app.State.Entries)
	}
}

func post(h http.Handler, remote string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHTTP(t *testing.T) {
	env := newTestEnv(t)
	env.app.Init()
	h := env.app.Handler()

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.23:51234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `value="198.51.100.23"`) {
		t.Fatalf("GET: %d, address not prefilled", w.Code)
	}
	if !strings.Contains(w.Body.String(), `value="7d" selected`) {
		t.Error("7 days is not the default choice")
	}

	r = httptest.NewRequest("GET", "/other", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("unknown path: %d", w.Code)
	}

	form := url.Values{"address": {"198.51.100.23"}, "expiry": {"30d"}, "password": {"secret-pw"}, "action": {"allow"}}
	if w := post(h, "198.51.100.23:1", form); w.Code != 200 || !strings.Contains(w.Body.String(), "is allowed until 2027-01-03") {
		t.Fatalf("allow: %d %s", w.Code, w.Body.String())
	}
	if r := env.rule(); !slices.Equal(r.Addrs, []string{"198.51.100.23"}) {
		t.Fatalf("rule = %+v", r)
	}

	form.Set("action", "disallow")
	if w := post(h, "198.51.100.23:1", form); w.Code != 200 || !strings.Contains(w.Body.String(), "no longer allowed") {
		t.Fatalf("disallow: %d", w.Code)
	}

	form.Set("action", "allow")
	form.Set("address", "0.0.0.0/0")
	if w := post(h, "198.51.100.23:1", form); w.Code != 400 {
		t.Fatalf("0.0.0.0/0 accepted: %d", w.Code)
	}
}

func TestLockout(t *testing.T) {
	env := newTestEnv(t)
	env.app.Init()
	h := env.app.Handler()
	bad := url.Values{"address": {"203.0.113.9"}, "expiry": {"7d"}, "password": {"nope"}, "action": {"allow"}}
	for i := 0; i < 5; i++ {
		if w := post(h, "203.0.113.9:1", bad); w.Code != 403 {
			t.Fatalf("attempt %d: %d", i+1, w.Code)
		}
	}
	good := url.Values{"address": {"203.0.113.9"}, "expiry": {"7d"}, "password": {"secret-pw"}, "action": {"allow"}}
	if w := post(h, "203.0.113.9:1", good); w.Code != 429 {
		t.Fatalf("locked-out client got %d, want 429", w.Code)
	}
	// Other clients are not affected.
	if w := post(h, "203.0.113.10:1", good); w.Code != 200 {
		t.Fatalf("other client: %d", w.Code)
	}
	env.now = env.now.Add(16 * time.Minute)
	if w := post(h, "203.0.113.9:1", good); w.Code != 200 {
		t.Fatalf("after lockout: %d", w.Code)
	}
}

func TestURLPath(t *testing.T) {
	ok := map[string]string{
		"":                      "/",
		"/":                     "/",
		"jasl128sadbpaisdjbs":   "/jasl128sadbpaisdjbs",
		"/jasl128sadbpaisdjbs/": "/jasl128sadbpaisdjbs",
		"/a/b-c_d.e~f":          "/a/b-c_d.e~f",
	}
	for in, want := range ok {
		if got, err := normalizeURLPath(in); err != nil || got != want {
			t.Errorf("normalizeURLPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"/a b", "/a?b", "/a//b", "/../x", "/a/./b", "/a%20b", "/<x>"} {
		if got, err := normalizeURLPath(in); err == nil {
			t.Errorf("normalizeURLPath(%q) = %q; want error", in, got)
		}
	}
	c1, _ := NewConfig()
	c2, _ := NewConfig()
	if len(c1.Path) != 21 || c1.Path == c2.Path || c1.Validate() != nil {
		t.Errorf("NewConfig paths %q %q", c1.Path, c2.Path)
	}
}

func TestSecretPath(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.Path = "/jasl128sadbpaisdjbs"
	env.app.Init()
	h := env.app.Handler()
	get := func(p string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", p, nil)
		r.RemoteAddr = "198.51.100.23:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/", "/jasl", "/jasl128sadbpaisdjbsX", "/favicon.ico"} {
		if w := get(p); w.Code != 404 {
			t.Errorf("GET %s = %d, want 404", p, w.Code)
		}
	}
	for _, p := range []string{"/jasl128sadbpaisdjbs", "/jasl128sadbpaisdjbs/"} {
		w := get(p)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/jasl128sadbpaisdjbs"`) {
			t.Errorf("GET %s = %d or form does not post back to the path", p, w.Code)
		}
	}
	form := url.Values{"address": {"198.51.100.23"}, "expiry": {"7d"}, "password": {"secret-pw"}, "action": {"allow"}}
	r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 || env.rule().Enabled {
		t.Errorf("POST / must be 404 and change nothing, got %d", w.Code)
	}
}

func TestEnsureCertIsReused(t *testing.T) {
	dir := t.TempDir()
	_, fp1, created1, err := ensureCert(dir)
	if err != nil || !created1 {
		t.Fatalf("first ensureCert: created=%v err=%v", created1, err)
	}
	_, fp2, created2, err := ensureCert(dir)
	if err != nil || created2 || fp1 != fp2 {
		t.Fatalf("second ensureCert must reuse the certificate: created=%v %s vs %s, %v", created2, fp1, fp2, err)
	}
	if len(fp1) != 95 {
		t.Errorf("fingerprint %q", fp1)
	}
}

func TestHTTPSServer(t *testing.T) {
	env := newTestEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	env.app.Cfg.Port = port
	env.app.Cfg.Path = "/secret"
	if err := env.app.Start(); err != nil {
		t.Fatal(err)
	}
	defer env.app.Stop()

	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := fmt.Sprintf("127.0.0.1:%d", port)

	resp, err := client.Get("https://" + base + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.TLS == nil {
		t.Fatalf("https: %d, tls=%v", resp.StatusCode, resp.TLS != nil)
	}

	resp, err = client.Get("http://" + base + "/secret?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || loc != "https://"+base+"/secret?x=1" {
		t.Fatalf("plain http: %d Location=%q", resp.StatusCode, loc)
	}

	form := url.Values{"address": {"198.51.100.23"}, "expiry": {"7d"}, "password": {"secret-pw"}, "action": {"allow"}}
	resp, err = client.PostForm("https://"+base+"/secret", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !env.rule().Enabled {
		t.Fatalf("allow over https: %d", resp.StatusCode)
	}
}
