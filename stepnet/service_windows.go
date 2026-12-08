//go:build windows

package stepnet

import (
	"errors"
	"fmt"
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
		if err == nil && cfg.BinaryPathName != sysPath {
			cfg.BinaryPathName = sysPath
			if err := s.UpdateConfig(cfg); err != nil {
				s.Close()
				return fmt.Errorf("stepnet: update service path: %w", err)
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

// Unload stops the driver. WFP objects go away with it.
func Unload() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stepnet: stop driver: %w", err)
	}
	return nil
}
