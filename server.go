package main

import (
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type pageData struct {
	Host     string
	Action   string
	ClientIP string
	Address  string
	Expiry   string
	Options  []ExpiryOption
	Message  string
	Error    string
	Version  string
}

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleIndex)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return host
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if p := a.Cfg.Path; r.URL.Path != p && r.URL.Path != strings.TrimSuffix(p, "/")+"/" {
		http.NotFound(w, r)
		return
	}
	client := clientIP(r)
	d := &pageData{
		Host:     a.host,
		Action:   a.Cfg.Path,
		ClientIP: client,
		Address:  client,
		Expiry:   a.Cfg.DefaultExpiry,
		Options:  ExpiryOptions,
		Version:  version,
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.render(w, http.StatusOK, d)
	case http.MethodPost:
		status := a.handlePost(w, r, d, client)
		a.render(w, status, d)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handlePost(w http.ResponseWriter, r *http.Request, d *pageData, client string) int {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		d.Error = "Bad request."
		return http.StatusBadRequest
	}
	d.Address = strings.TrimSpace(r.PostFormValue("address"))
	if e := r.PostFormValue("expiry"); e != "" {
		d.Expiry = e
	}
	action := r.PostFormValue("action")
	now := a.Now()

	if wait, blocked := a.limiter.Blocked(client, now); blocked {
		a.Log.Printf("REJECTED %s: locked out for another %s", client, wait.Round(time.Second))
		d.Error = fmt.Sprintf("Too many wrong passwords. Try again in %d min.", int(wait.Minutes())+1)
		return http.StatusTooManyRequests
	}
	if a.Cfg.PasswordHash == "" {
		d.Error = "No password is set on the server yet (run: WindowsPortOpen.exe passwd)."
		return http.StatusServiceUnavailable
	}
	if !VerifyPassword(a.Cfg.PasswordHash, r.PostFormValue("password")) {
		fails, locked := a.limiter.Fail(client, now)
		a.Log.Printf("AUTH FAILED from %s (action=%s address=%q, failure %d/%d)", client, action, d.Address, fails, a.Cfg.MaxFailures)
		if locked {
			a.Log.Printf("LOCKED OUT %s for %d min", client, a.Cfg.LockoutMinutes)
		}
		time.Sleep(a.FailDelay)
		d.Error = "Wrong password."
		return http.StatusForbidden
	}
	a.limiter.Success(client)

	addr, err := NormalizeAddress(d.Address)
	if err != nil {
		d.Error = err.Error()
		return http.StatusBadRequest
	}
	d.Address = addr
	by := "web from " + client

	switch action {
	case "allow":
		opt, ok := FindExpiry(d.Expiry)
		if !ok {
			d.Error = "Choose how long to allow the address."
			return http.StatusBadRequest
		}
		e, err := a.Allow(addr, opt, by)
		if err != nil {
			d.Error = "Could not update the firewall: " + err.Error()
			return http.StatusInternalServerError
		}
		d.Message = fmt.Sprintf("%s is allowed %s.", addr, describeExpiry(e))
	case "disallow":
		removed, err := a.Disallow(addr, by)
		if err != nil {
			d.Error = "Could not update the firewall: " + err.Error()
			return http.StatusInternalServerError
		}
		if removed {
			d.Message = fmt.Sprintf("%s is no longer allowed.", addr)
		} else {
			d.Message = fmt.Sprintf("%s was not in the allowed list.", addr)
		}
	default:
		d.Error = "Unknown action."
		return http.StatusBadRequest
	}
	return http.StatusOK
}

func (a *App) render(w http.ResponseWriter, status int, d *pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pageTmpl.Execute(w, d); err != nil {
		a.Log.Printf("render: %v", err)
	}
}

// Limiter locks out a client IP after too many wrong passwords.
type Limiter struct {
	mu      sync.Mutex
	max     int
	lockout time.Duration
	m       map[string]*limitEntry
}

type limitEntry struct {
	fails int
	first time.Time
	until time.Time
}

func NewLimiter(max int, lockout time.Duration) *Limiter {
	return &Limiter{max: max, lockout: lockout, m: map[string]*limitEntry{}}
}

func (l *Limiter) Blocked(ip string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.m[ip]; ok && now.Before(e.until) {
		return e.until.Sub(now), true
	}
	return 0, false
}

// Fail records a wrong password; failures count within one lockout period.
func (l *Limiter) Fail(ip string, now time.Time) (fails int, locked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 {
		for k, e := range l.m {
			if now.After(e.until) && now.Sub(e.first) > l.lockout {
				delete(l.m, k)
			}
		}
	}
	e, ok := l.m[ip]
	if !ok || now.Sub(e.first) > l.lockout {
		e = &limitEntry{first: now}
		l.m[ip] = e
	}
	e.fails++
	fails = e.fails
	if e.fails >= l.max {
		e.until = now.Add(l.lockout)
		e.fails = 0
		e.first = now
		locked = true
	}
	return fails, locked
}

func (l *Limiter) Success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}

var pageTmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Host}} · WindowsPortOpen</title>
<style>
:root{color-scheme:light dark;--fg:#1d1d1f;--muted:#6e6e73;--bg:#f2f2f4;--card:#fff;--field:#fafafa;--line:#d2d2d7;--accent:#0a63c9;--ok:#1a7f37;--okbg:#e9f6ec;--err:#b42318;--errbg:#fdecea}
@media (prefers-color-scheme:dark){:root{--fg:#f2f2f4;--muted:#a1a1a6;--bg:#161618;--card:#232326;--field:#1b1b1d;--line:#3a3a3d;--accent:#4c9bff;--ok:#5ccb7c;--okbg:#16281c;--err:#ff7b72;--errbg:#2d1715}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{width:min(400px,calc(100% - 32px));background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 2px;word-break:break-all}
.sub{color:var(--muted);margin:0 0 18px;font-size:13px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}
input,select{width:100%;padding:9px 11px;font:inherit;color:inherit;background:var(--field);border:1px solid var(--line);border-radius:8px}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:-1px;border-color:transparent}
#address{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace}
.row{display:flex;gap:10px;margin-top:22px}
button{flex:1;padding:10px;font:inherit;font-weight:600;border-radius:8px;cursor:pointer}
.allow{background:var(--accent);color:#fff;border:1px solid var(--accent)}
.disallow{background:transparent;color:var(--fg);border:1px solid var(--line)}
button:hover{filter:brightness(1.08)}
.msg{padding:10px 12px;border-radius:8px;margin:0 0 6px;font-size:14px}
.ok{color:var(--ok);background:var(--okbg)}
.err{color:var(--err);background:var(--errbg)}
footer{margin-top:20px;font-size:12px;color:var(--muted)}
</style>
</head>
<body>
<main>
<h1>{{.Host}}</h1>
<p class="sub">Allow an IP address through this server's firewall.</p>
{{if .Message}}<p class="msg ok" role="status">{{.Message}}</p>{{end}}
{{if .Error}}<p class="msg err" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="{{.Action}}">
<label for="address">IP address</label>
<input id="address" name="address" value="{{.Address}}" required spellcheck="false" autocomplete="off">
<label for="expiry">Allow for</label>
<select id="expiry" name="expiry">{{range .Options}}
<option value="{{.Key}}"{{if eq .Key $.Expiry}} selected{{end}}>{{.Label}}</option>{{end}}
</select>
<label for="password">Password</label>
<input id="password" name="password" type="password" required autocomplete="current-password" autofocus>
<div class="row">
<button class="allow" name="action" value="allow">Allow</button>
<button class="disallow" name="action" value="disallow">Disallow</button>
</div>
</form>
<footer>Your IP: {{.ClientIP}} · WindowsPortOpen {{.Version}}</footer>
</main>
</body>
</html>
`))
