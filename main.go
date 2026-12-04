// WindowsPortOpen: a tiny web page that adds the visitor's IP address to a
// Windows Firewall allow rule (TRUSTED_IPS), so RDP can stay closed to the
// rest of the internet.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

var version = "dev" // set at build time: -ldflags "-X main.version=v1.2.3"

const serviceName = "WindowsPortOpen"

var errWindowsOnly = errors.New("this command only works on Windows")

const usage = `WindowsPortOpen %s

Usage: WindowsPortOpen.exe <command> [options]

Setup (run in an elevated PowerShell):
  install [-port N] [-path P] [-password P]
                                    install/update and start the Windows service
  uninstall [-remove-rules]         remove the service (and with -remove-rules
                                    the TRUSTED_IPS rule too)
  passwd [-password P]              change the page password
  rdp-lockdown [-yes]               close public RDP: only trusted IPs can connect
  rdp-restore                       re-enable the RDP rules rdp-lockdown disabled

Trusted list:
  list                              show trusted addresses
  allow <ip|cidr> [-expiry 7d|30d|1y|permanent]
  deny <ip|cidr>

Other:
  run                               run in this console instead of as a service
  version

Files next to the .exe: config.json, state.json, cert.pem, key.pem, WindowsPortOpen.log
`

func main() {
	if isWindowsService() {
		runAsService()
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "run":
		err = cmdRun(args)
	case "passwd", "password":
		err = cmdPasswd(args)
	case "list":
		err = cmdList(args)
	case "allow":
		err = cmdAllow(args)
	case "deny", "disallow":
		err = cmdDeny(args)
	case "rdp-lockdown":
		err = cmdRDPLockdown(args)
	case "rdp-restore":
		err = cmdRDPRestore(args)
	case "version", "-v", "--version":
		fmt.Println(version)
	case "help", "-h", "--help", "/?":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, cmd, version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// appDir is the folder holding the executable, config, state and log.
// WPO_DIR overrides it (handy for development).
func appDir() (string, error) {
	if d := os.Getenv("WPO_DIR"); d != "" {
		return filepath.Abs(d)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(exe), nil
}

// splitPositional allows "allow 1.2.3.4 -expiry 30d" as well as
// "allow -expiry 30d 1.2.3.4".
func splitPositional(fs *flag.FlagSet, args []string) (string, error) {
	var pos string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if pos == "" {
		pos = fs.Arg(0)
	}
	return pos, nil
}

// withServiceStopped runs fn while the service is stopped, so the service
// and this command never write state.json at the same time.
func withServiceStopped(fn func() error) error {
	_, running, err := serviceStatus()
	if err != nil {
		return err
	}
	if running {
		fmt.Println("Stopping the service...")
		if err := serviceStop(); err != nil {
			return err
		}
	}
	ferr := fn()
	if running {
		fmt.Println("Starting the service...")
		if err := serviceStart(); err != nil {
			return errors.Join(ferr, err)
		}
	}
	return ferr
}

func promptPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("cannot ask for a password here; pass -password")
	}
	fmt.Print("Password for the web page: ")
	p1, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return "", err
	}
	if err := checkPasswordStrength(string(p1)); err != nil {
		return "", err
	}
	fmt.Print("Repeat the password: ")
	p2, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return "", err
	}
	if string(p1) != string(p2) {
		return "", errors.New("the passwords do not match")
	}
	return string(p1), nil
}

func confirm(question string) bool {
	fmt.Print(question)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	port := fs.Int("port", 0, "port for the web page (default 22912, or keep the configured one)")
	urlPath := fs.String("path", "", "URL path of the page, e.g. /jasl128sadbpaisdjbs; \"random\" makes a new one, \"/\" serves at the root (new installs get a random path; otherwise the configured one is kept)")
	password := fs.String("password", "", "page password (asked interactively when omitted)")
	force := fs.Bool("force", false, "install even from a folder under C:\\Users")
	fs.Parse(args)

	if runtime.GOOS != "windows" {
		return errWindowsOnly
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	dir, err := appDir()
	if err != nil {
		return err
	}
	exe := filepath.Join(dir, filepath.Base(os.Args[0]))
	if e, err := os.Executable(); err == nil {
		exe = e
	}
	users := strings.ToLower(os.Getenv("SystemDrive") + `\Users\`)
	if strings.HasPrefix(strings.ToLower(dir), users) && !*force {
		return fmt.Errorf("the service runs as SYSTEM from %s; put WindowsPortOpen.exe in a folder like C:\\WindowsPortOpen first (or use -force)", dir)
	}

	cfgPath := filepath.Join(dir, configFile)
	cfg, err := LoadConfig(cfgPath)
	if errors.Is(err, iofs.ErrNotExist) {
		cfg, err = NewConfig()
	}
	if err != nil {
		return err
	}
	if *port != 0 {
		cfg.Port = *port
	}
	switch *urlPath {
	case "":
	case "random":
		if cfg.Path, err = randomURLPath(); err != nil {
			return err
		}
	default:
		if cfg.Path, err = normalizeURLPath(*urlPath); err != nil {
			return err
		}
	}
	if cfg.PasswordHash == "" || *password != "" {
		pw := *password
		if pw == "" {
			if pw, err = promptPassword(); err != nil {
				return err
			}
		} else if err := checkPasswordStrength(pw); err != nil {
			return err
		}
		if cfg.PasswordHash, err = HashPassword(pw); err != nil {
			return err
		}
	}

	if _, running, err := serviceStatus(); err != nil {
		return err
	} else if running {
		fmt.Println("Stopping the running service...")
		if err := serviceStop(); err != nil {
			return err
		}
	}
	if err := cfg.Save(cfgPath); err != nil {
		return err
	}
	if err := secureDir(dir); err != nil {
		fmt.Printf("warning: could not restrict access to %s: %v\n", dir, err)
	}
	fingerprint := ""
	if cfg.HTTPS {
		_, fp, _, err := ensureCert(dir)
		if err != nil {
			return fmt.Errorf("TLS certificate: %w", err)
		}
		fingerprint = fmt.Sprintf("\n  Certificate (self-signed) SHA-256 fingerprint:\n           %s\n           Your browser will warn once; you may compare this fingerprint.\n", fp)
	}
	if err := serviceInstall(exe); err != nil {
		return err
	}
	fmt.Println("Starting the service...")
	if err := serviceStart(); err != nil {
		return fmt.Errorf("%w (see %s)", err, filepath.Join(dir, logFile))
	}
	host, _ := os.Hostname()
	fmt.Printf(`
Installed. The service %q is running and starts with Windows.

  Page:    %s://%s:%d%s
           (or use the server's public IP / DNS name instead of %s)
%s  Rule:    Windows Firewall rule %q (managed by the service)
  Folder:  %s  (config.json, state.json, %s)

Next: open the page from your computer and allow your IP, then run
  .\WindowsPortOpen.exe rdp-lockdown
to close RDP to everyone else.
`, serviceName, cfg.Scheme(), host, cfg.Port, cfg.Path, host, fingerprint, cfg.RuleName, dir, logFile)
	return nil
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	removeRules := fs.Bool("remove-rules", false, "also delete the trusted-IPs rule and re-enable RDP rules disabled by rdp-lockdown")
	fs.Parse(args)
	if runtime.GOOS != "windows" {
		return errWindowsOnly
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	dir, err := appDir()
	if err != nil {
		return err
	}
	logger, closer, err := openLogger(dir, true)
	if err != nil {
		return err
	}
	defer closer.Close()

	if exists, running, err := serviceStatus(); err != nil {
		return err
	} else if exists {
		if running {
			if err := serviceStop(); err != nil {
				return err
			}
		}
		if err := serviceRemove(); err != nil {
			return err
		}
		logger.Printf("service %q removed", serviceName)
	}
	fw := newFirewall(logger)
	if err := fw.RemoveRule(listenerRuleName); err != nil {
		return err
	}
	logger.Printf("firewall rule %q removed", listenerRuleName)

	cfg, cerr := LoadConfig(filepath.Join(dir, configFile))
	if *removeRules {
		st, err := LoadState(filepath.Join(dir, stateFile))
		if err != nil {
			return err
		}
		if len(st.DisabledRDPRules) > 0 {
			if err := enableRules(st.DisabledRDPRules); err != nil {
				return fmt.Errorf("re-enabling RDP rules: %w", err)
			}
			logger.Printf("re-enabled RDP rules: %s", strings.Join(st.DisabledRDPRules, ", "))
			st.DisabledRDPRules = nil
			if err := st.Save(filepath.Join(dir, stateFile)); err != nil {
				return err
			}
		}
		rule := defaultRuleName
		if cerr == nil {
			rule = cfg.RuleName
		}
		if err := fw.RemoveRule(rule); err != nil {
			return err
		}
		logger.Printf("firewall rule %q removed", rule)
	} else {
		rule := defaultRuleName
		if cerr == nil {
			rule = cfg.RuleName
		}
		fmt.Printf("Kept firewall rule %q so trusted IPs keep access. Use -remove-rules to delete it.\n", rule)
	}
	fmt.Printf("Uninstalled. %s still holds config, state and log; delete the folder to remove everything.\n", dir)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	fs.Parse(args)
	if err := requireAdmin(); err != nil {
		return err
	}
	if _, running, err := serviceStatus(); err != nil {
		return err
	} else if running {
		return fmt.Errorf("the %s service is running; stop it first (Stop-Service %s)", serviceName, serviceName)
	}
	dir, err := appDir()
	if err != nil {
		return err
	}
	logger, closer, err := openLogger(dir, true)
	if err != nil {
		return err
	}
	defer closer.Close()
	if runtime.GOOS != "windows" {
		logger.Printf("not on Windows: using a fake firewall that only logs")
	}
	app, err := LoadApp(dir, logger)
	if err != nil {
		return err
	}
	if err := app.Start(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Open %s://localhost:%d%s  (Ctrl+C to stop)\n", app.Cfg.Scheme(), app.Cfg.Port, app.Cfg.Path)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	app.Stop()
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	password := fs.String("password", "", "new password (asked interactively when omitted)")
	fs.Parse(args)
	if err := requireAdmin(); err != nil {
		return err
	}
	dir, err := appDir()
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, configFile)
	cfg, err := LoadConfig(cfgPath)
	if errors.Is(err, iofs.ErrNotExist) {
		cfg, err = NewConfig()
	}
	if err != nil {
		return err
	}
	pw := *password
	if pw == "" {
		if pw, err = promptPassword(); err != nil {
			return err
		}
	} else if err := checkPasswordStrength(pw); err != nil {
		return err
	}
	if cfg.PasswordHash, err = HashPassword(pw); err != nil {
		return err
	}
	if err := withServiceStopped(func() error { return cfg.Save(cfgPath) }); err != nil {
		return err
	}
	if logger, closer, err := openLogger(dir, false); err == nil {
		logger.Printf("password changed")
		closer.Close()
	}
	fmt.Println("Password changed.")
	return nil
}

func cmdList(args []string) error {
	dir, err := appDir()
	if err != nil {
		return err
	}
	cfg, err := LoadConfig(filepath.Join(dir, configFile))
	if err != nil {
		return err
	}
	st, err := LoadState(filepath.Join(dir, stateFile))
	if err != nil {
		return err
	}
	fmt.Printf("Firewall rule %q, page at %s://<server>:%d%s\n\n", cfg.RuleName, cfg.Scheme(), cfg.Port, cfg.Path)
	if len(st.Entries) == 0 {
		fmt.Println("No trusted addresses.")
	} else {
		now := time.Now()
		entries := slices.Clone(st.Entries)
		slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Address, b.Address) })
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ADDRESS\tEXPIRES\tADDED\tBY")
		for _, e := range entries {
			exp := "permanent"
			if e.Expires != nil {
				exp = formatTime(*e.Expires)
				if e.Expired(now) {
					exp += " (expired)"
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Address, exp, formatTime(e.Added), e.By)
		}
		tw.Flush()
	}
	if len(st.DisabledRDPRules) > 0 {
		fmt.Printf("\nRDP lockdown is on; disabled rules: %s\n", strings.Join(st.DisabledRDPRules, ", "))
	}
	return nil
}

// withApp loads the app (service stopped), syncs the rule and runs fn.
func withApp(fn func(*App) error) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	dir, err := appDir()
	if err != nil {
		return err
	}
	logger, closer, err := openLogger(dir, false)
	if err != nil {
		return err
	}
	defer closer.Close()
	return withServiceStopped(func() error {
		app, err := LoadApp(dir, logger)
		if err != nil {
			return err
		}
		app.Init()
		if !app.SyncOK() {
			return fmt.Errorf("could not update firewall rule %q; see %s", app.Cfg.RuleName, filepath.Join(dir, logFile))
		}
		return fn(app)
	})
}

func cmdAllow(args []string) error {
	fs := flag.NewFlagSet("allow", flag.ExitOnError)
	expiry := fs.String("expiry", "", "7d, 30d, 1y or permanent (default: default_expiry from config.json)")
	raw, err := splitPositional(fs, args)
	if err != nil {
		return err
	}
	if raw == "" {
		return errors.New("usage: allow <ip|cidr> [-expiry 7d|30d|1y|permanent]")
	}
	addr, err := NormalizeAddress(raw)
	if err != nil {
		return err
	}
	return withApp(func(app *App) error {
		key := *expiry
		if key == "" {
			key = app.Cfg.DefaultExpiry
		}
		opt, ok := FindExpiry(key)
		if !ok {
			return fmt.Errorf("expiry %q: must be one of %s", key, expiryKeys())
		}
		e, err := app.Allow(addr, opt, "command line")
		if err != nil {
			return err
		}
		fmt.Printf("%s is allowed %s.\n", addr, describeExpiry(e))
		return nil
	})
}

func cmdDeny(args []string) error {
	fs := flag.NewFlagSet("deny", flag.ExitOnError)
	raw, err := splitPositional(fs, args)
	if err != nil {
		return err
	}
	if raw == "" {
		return errors.New("usage: deny <ip|cidr>")
	}
	addr := normalizeFirewallAddress(raw)
	return withApp(func(app *App) error {
		removed, err := app.Disallow(addr, "command line")
		if err != nil {
			return err
		}
		if removed {
			fmt.Printf("%s is no longer allowed.\n", addr)
		} else {
			fmt.Printf("%s was not in the list.\n", addr)
		}
		return nil
	})
}

func cmdRDPLockdown(args []string) error {
	fs := flag.NewFlagSet("rdp-lockdown", flag.ExitOnError)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	fs.Parse(args)
	if runtime.GOOS != "windows" {
		return errWindowsOnly
	}
	return withApp(func(app *App) error {
		port := rdpPort()
		// Never lock out the people connected right now.
		clients, err := rdpClients(port)
		if err != nil {
			fmt.Printf("warning: could not list current RDP connections: %v\n", err)
		}
		opt, _ := FindExpiry(app.Cfg.DefaultExpiry)
		for _, c := range clients {
			addr, err := NormalizeAddress(c)
			if err != nil {
				continue
			}
			if _, ok := app.Lookup(addr); ok {
				continue
			}
			e, err := app.Allow(addr, opt, "rdp-lockdown (connected RDP client)")
			if err != nil {
				return err
			}
			fmt.Printf("Added your current RDP connection %s (allowed %s).\n", addr, describeExpiry(e))
		}
		active := app.State.Active(app.Now())
		if len(active) == 0 {
			return errors.New("the trusted list is empty, so nobody could connect; allow an address first (WindowsPortOpen.exe allow <ip>)")
		}
		problems, err := firewallProfileProblems()
		if err != nil {
			return err
		}
		if len(problems) > 0 {
			return fmt.Errorf("Windows Firewall would not block anything: %s", strings.Join(problems, "; "))
		}
		fmt.Printf("\nTrusted addresses (rule %q): %s\n", app.Cfg.RuleName, strings.Join(active, ", "))
		fmt.Printf("This disables every enabled inbound rule that allows port %d from any address.\n", port)
		if !*yes && !confirm("Type yes to continue: ") {
			return errors.New("cancelled")
		}
		disabled, err := disableOpenRDPRules(port, []string{app.Cfg.RuleName, listenerRuleName})
		for _, r := range disabled {
			fmt.Printf("Disabled: %s\n", r)
			app.Log.Printf("RDP LOCKDOWN: disabled rule %s", r)
			if !slices.Contains(app.State.DisabledRDPRules, r.Name) {
				app.State.DisabledRDPRules = append(app.State.DisabledRDPRules, r.Name)
			}
		}
		app.SaveState()
		if err != nil {
			return err
		}
		if len(disabled) == 0 {
			fmt.Printf("No rule allowed port %d from everywhere; nothing to disable.\n", port)
		}
		fmt.Printf("Done. RDP (port %d) now accepts only trusted addresses. Undo: WindowsPortOpen.exe rdp-restore\n", port)
		return nil
	})
}

func cmdRDPRestore(args []string) error {
	fs := flag.NewFlagSet("rdp-restore", flag.ExitOnError)
	fs.Parse(args)
	if runtime.GOOS != "windows" {
		return errWindowsOnly
	}
	return withApp(func(app *App) error {
		names := app.State.DisabledRDPRules
		if len(names) == 0 {
			fmt.Println("rdp-lockdown has not disabled any rules; nothing to restore.")
			return nil
		}
		if err := enableRules(names); err != nil {
			return err
		}
		app.Log.Printf("RDP RESTORE: re-enabled rules %s", strings.Join(names, ", "))
		fmt.Printf("Re-enabled: %s\nRDP is reachable from any address again.\n", strings.Join(names, ", "))
		app.State.DisabledRDPRules = nil
		app.SaveState()
		return nil
	})
}

// fwRuleRef names a firewall rule.
type fwRuleRef struct{ Name, DisplayName string }

func (r fwRuleRef) String() string {
	if r.DisplayName == "" || r.DisplayName == r.Name {
		return r.Name
	}
	return fmt.Sprintf("%s (%s)", r.DisplayName, r.Name)
}
