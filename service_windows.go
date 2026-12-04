//go:build windows

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

func runAsService() {
	dir, err := appDir()
	if err != nil {
		os.Exit(1)
	}
	logger, closer, err := openLogger(dir, false)
	if err != nil {
		os.Exit(1)
	}
	defer closer.Close()
	if err := svc.Run(serviceName, &svcHandler{dir: dir, log: logger}); err != nil {
		logger.Printf("FATAL: service: %v", err)
	}
}

type svcHandler struct {
	dir string
	log *log.Logger
}

func (h *svcHandler) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	app, err := LoadApp(h.dir, h.log)
	if err == nil {
		err = app.Start()
	}
	if err != nil {
		h.log.Printf("FATAL: %v", err)
		return true, 1
	}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			app.Stop()
			return false, 0
		}
	}
	return false, 0
}

func requireAdmin() error {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	return errors.New("run this from an elevated PowerShell (Run as administrator)")
}

func serviceStatus() (exists, running bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, false, nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return true, false, err
	}
	return true, st.State != svc.Stopped, nil
}

func serviceInstall(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	const desc = "Web page that adds IP addresses to the TRUSTED_IPS Windows Firewall rule. https://github.com/expofp/WindowsPortOpen"
	s, err := m.OpenService(serviceName)
	if err == nil {
		cfg, err := s.Config()
		if err != nil {
			s.Close()
			return err
		}
		cfg.BinaryPathName = syscall.EscapeArg(exe)
		cfg.StartType = mgr.StartAutomatic
		cfg.DisplayName = serviceName
		cfg.Description = desc
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: serviceName,
			Description: desc,
			StartType:   mgr.StartAutomatic,
		})
		if err != nil {
			return err
		}
	}
	defer s.Close()
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 24*60*60); err != nil {
		return err
	}
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

func serviceRemove() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	return s.Delete()
}

func serviceStart() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	return waitState(s, svc.Running)
}

func serviceStop() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	return waitState(s, svc.Stopped)
}

func waitState(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return errors.New("the service stopped right after starting")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for the service (state %d)", st.State)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// secureDir limits the folder to Administrators and SYSTEM: the service runs
// as SYSTEM from here, so nobody else may replace the .exe or read the config.
func secureDir(dir string) error {
	out, err := exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
		"/grant:r", "*S-1-5-18:(OI)(CI)F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, out)
	}
	return nil
}
