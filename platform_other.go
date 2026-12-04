//go:build !windows

// Non-Windows build: for development only. The firewall is faked and
// service commands are unavailable.
package main

import "log"

func isWindowsService() bool                           { return false }
func runAsService()                                    {}
func newFirewall(l *log.Logger) Firewall               { return NewFakeFirewall(l) }
func requireAdmin() error                              { return nil }
func serviceStatus() (exists, running bool, err error) { return false, false, nil }
func serviceInstall(exe string) error                  { return errWindowsOnly }
func serviceRemove() error                             { return errWindowsOnly }
func serviceStart() error                              { return errWindowsOnly }
func serviceStop() error                               { return errWindowsOnly }
func secureDir(dir string) error                       { return nil }

func rdpPort() int                               { return 3389 }
func rdpClients(port int) ([]string, error)      { return nil, errWindowsOnly }
func firewallProfileProblems() ([]string, error) { return nil, errWindowsOnly }
func enableRules(names []string) error           { return errWindowsOnly }
func disableOpenRDPRules(port int, exclude []string) ([]fwRuleRef, error) {
	return nil, errWindowsOnly
}
