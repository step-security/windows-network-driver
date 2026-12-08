//go:build windows

package stepnet

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ServiceName is the kernel service name of the driver.
const ServiceName = "stepnet"

// Load creates (or updates) the kernel driver service for sysPath and starts it.
// It is a no-op if the driver is already running from the same path.
func Load(sysPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("stepnet: connect to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		s, err = m.CreateService(ServiceName, sysPath, mgr.Config{
			ServiceType:  windows.SERVICE_KERNEL_DRIVER,
			StartType:    mgr.StartManual,
			ErrorControl: mgr.ErrorNormal,
			DisplayName:  "StepSecurity network driver",
			Dependencies: []string{"BFE"},
		})
		if err != nil {
			return fmt.Errorf("stepnet: create service: %w", err)
		}
	} else {
		cfg, err := s.Config()
		if err != nil {
			s.Close()
			return fmt.Errorf("stepnet: query service config: %w", err)
		}
		if !samePath(cfg.BinaryPathName, sysPath) {
			// A running driver keeps its old image until restarted: stop it first.
			if err := stopAndWait(s); err != nil {
				s.Close()
				return err
			}
			// Change only the binary path: mgr.UpdateConfig also writes fields
			// (description, delayed start) that kernel driver services reject.
			p, perr := windows.UTF16PtrFromString(sysPath)
			if perr == nil {
				perr = windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
					windows.SERVICE_NO_CHANGE, p, nil, nil, nil, nil, nil, nil)
			}
			if perr != nil {
				s.Close()
				return fmt.Errorf("stepnet: update service path: %w", perr)
			}
		}
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("stepnet: start driver: %w", err)
	}
	for i := 0; i < 50; i++ {
		st, err = s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("stepnet: driver did not reach running state")
}

// samePath compares service image paths; the SCM stores kernel driver paths
// as \??\C:\... or \SystemRoot\....
func samePath(a, b string) bool {
	trim := func(s string) string {
		s = strings.TrimPrefix(s, `\??\`)
		return strings.ToLower(strings.Trim(s, `"`))
	}
	return trim(a) == trim(b)
}

// Unload stops the driver. WFP objects go away with it.
func Unload() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil // never installed: nothing to stop
	}
	if err != nil {
		return fmt.Errorf("stepnet: open driver service: %w", err)
	}
	defer s.Close()
	return stopAndWait(s)
}

func stopAndWait(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stepnet: stop driver: %w", err)
	}
	for i := 0; i < 100; i++ {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("stepnet: query driver: %w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("stepnet: driver did not stop")
}
