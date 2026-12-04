//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

// The firewall is driven through the NetSecurity PowerShell cmdlets
// (New/Set/Get-NetFirewallRule), which ship with every Windows Server.

func newFirewall(l *log.Logger) Firewall { return psFirewall{} }

type psFirewall struct{}

// placeholderAddr is written when the trusted list is empty. The rule is
// disabled then; this only avoids leaving stale addresses in it.
const placeholderAddr = "127.0.0.1"

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func psArray(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = psQuote(s)
	}
	return "@(" + strings.Join(q, ",") + ")"
}

// runPS runs a PowerShell script and returns its stdout. The script is
// passed base64-encoded, so no command-line quoting is involved.
func runPS(script string) (string, error) {
	full := "$ErrorActionPreference='Stop'\n$ProgressPreference='SilentlyContinue'\ntry {\n" + script +
		"\n} catch { [Console]::Out.WriteLine('PSERROR=' + $_.Exception.Message); exit 1 }\n"
	u := utf16.Encode([]rune(full))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	out := stdout.String()
	if err != nil {
		for _, line := range strings.Split(out, "\n") {
			if msg, ok := strings.CutPrefix(strings.TrimSpace(line), "PSERROR="); ok {
				return out, errors.New(msg)
			}
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("powershell: %v: %s", err, msg)
		}
		return out, fmt.Errorf("powershell: %v", err)
	}
	return out, nil
}

// lines returns values of "KEY=value" lines in PowerShell output.
func lines(out, key string) []string {
	var vals []string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), key+"="); ok {
			vals = append(vals, v)
		}
	}
	return vals
}

func (psFirewall) SyncTrusted(rule string, addrs []string) error {
	enabled := "True"
	if len(addrs) == 0 {
		enabled, addrs = "False", []string{placeholderAddr}
	}
	script := fmt.Sprintf(`
$name = %s
$addrs = %s
$enabled = %s
$desc = 'Managed by WindowsPortOpen: allows all inbound traffic from trusted IPs. Edits here are overwritten; use the WindowsPortOpen page or WindowsPortOpen.exe allow/deny.'
$r = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
if (-not $r) {
  New-NetFirewallRule -Name $name -DisplayName $name -Group %s -Description $desc -Direction Inbound -Action Allow -Protocol Any -Profile Any -RemoteAddress $addrs -Enabled $enabled | Out-Null
} else {
  Set-NetFirewallRule -Name $name -Direction Inbound -Action Allow -Profile Any -RemoteAddress $addrs -Enabled $enabled
}`, psQuote(rule), psArray(addrs), psQuote(enabled), psQuote(ruleGroup))
	_, err := runPS(script)
	return err
}

func (psFirewall) TrustedAddresses(rule string) ([]string, bool, bool, error) {
	out, err := runPS(fmt.Sprintf(`
$r = Get-NetFirewallRule -Name %s -ErrorAction SilentlyContinue
if (-not $r) { 'EXISTS=False'; return }
'EXISTS=True'
'ENABLED=' + $r.Enabled
($r | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { 'ADDR=' + $_ }`, psQuote(rule)))
	if err != nil {
		return nil, false, false, err
	}
	exists := slicesHas(lines(out, "EXISTS"), "True")
	enabled := slicesHas(lines(out, "ENABLED"), "True")
	return lines(out, "ADDR"), enabled, exists, nil
}

func (psFirewall) EnsureListenerRule(port int) error {
	_, err := runPS(fmt.Sprintf(`
$name = %s
$display = 'WindowsPortOpen web page (TCP %d)'
$r = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
if (-not $r) {
  New-NetFirewallRule -Name $name -DisplayName $display -Group %s -Description 'Managed by WindowsPortOpen: the page where trusted IPs are added.' -Direction Inbound -Action Allow -Protocol TCP -LocalPort %d -Profile Any | Out-Null
} else {
  Set-NetFirewallRule -Name $name -NewDisplayName $display -Direction Inbound -Action Allow -Protocol TCP -LocalPort %d -Profile Any -Enabled True
}`, psQuote(listenerRuleName), port, psQuote(ruleGroup), port, port))
	return err
}

func (psFirewall) RemoveRule(rule string) error {
	_, err := runPS(fmt.Sprintf(`Remove-NetFirewallRule -Name %s -ErrorAction SilentlyContinue`, psQuote(rule)))
	return err
}

func slicesHas(vals []string, want string) bool {
	for _, v := range vals {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

// rdpPort reads the RDP listening port from the registry (default 3389).
func rdpPort() int {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, registry.QUERY_VALUE)
	if err != nil {
		return 3389
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("PortNumber")
	if err != nil || v == 0 || v > 65535 {
		return 3389
	}
	return int(v)
}

// rdpClients lists remote addresses with an established RDP connection.
func rdpClients(port int) ([]string, error) {
	out, err := runPS(fmt.Sprintf(`
Get-NetTCPConnection -LocalPort %d -State Established -ErrorAction SilentlyContinue |
  Select-Object -ExpandProperty RemoteAddress -Unique | ForEach-Object { 'ADDR=' + $_ }`, port))
	if err != nil {
		return nil, err
	}
	return lines(out, "ADDR"), nil
}

// firewallProfileProblems reports profiles that would make a lockdown
// pointless: firewall off, or inbound allowed by default.
func firewallProfileProblems() ([]string, error) {
	out, err := runPS(`Get-NetFirewallProfile | ForEach-Object { 'PROFILE=' + $_.Name + '|' + $_.Enabled + '|' + $_.DefaultInboundAction }`)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, l := range lines(out, "PROFILE") {
		p := strings.Split(strings.TrimSpace(l), "|")
		if len(p) != 3 {
			continue
		}
		if !strings.EqualFold(p[1], "True") {
			problems = append(problems, fmt.Sprintf("the %s profile is turned off", p[0]))
		}
		if strings.EqualFold(p[2], "Allow") {
			problems = append(problems, fmt.Sprintf("the %s profile allows inbound connections by default", p[0]))
		}
	}
	return problems, nil
}

// disableOpenRDPRules disables enabled inbound allow rules for TCP/UDP
// `port` that accept any remote address.
func disableOpenRDPRules(port int, exclude []string) ([]fwRuleRef, error) {
	out, err := runPS(fmt.Sprintf(`
$port = %s
$exclude = %s
$rules = Get-NetFirewallPortFilter -All |
  Where-Object { ($_.Protocol -eq 'TCP' -or $_.Protocol -eq 'UDP') -and ($_.LocalPort -contains $port) } |
  Get-NetFirewallRule |
  Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' -and ($exclude -notcontains $_.Name) } |
  Sort-Object -Property Name -Unique
foreach ($r in $rules) {
  $remote = ($r | Get-NetFirewallAddressFilter).RemoteAddress
  if ($remote -contains 'Any') {
    Disable-NetFirewallRule -Name $r.Name
    'RULE=' + $r.Name + '|' + $r.DisplayName
  }
}`, psQuote(strconv.Itoa(port)), psArray(exclude)))
	var refs []fwRuleRef
	for _, l := range lines(out, "RULE") {
		name, display, _ := strings.Cut(l, "|")
		refs = append(refs, fwRuleRef{Name: name, DisplayName: display})
	}
	return refs, err
}

func enableRules(names []string) error {
	_, err := runPS(fmt.Sprintf(`
$failed = @()
foreach ($n in %s) {
  try { Enable-NetFirewallRule -Name $n } catch { $failed += $n }
}
if ($failed.Count -gt 0) { throw ('could not re-enable: ' + ($failed -join ', ')) }`, psArray(names)))
	return err
}
