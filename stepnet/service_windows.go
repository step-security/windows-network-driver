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

	image := imagePath(sysPath)
	s, err := m.OpenService(ServiceName)
	if err != nil {
		s, err = createDriverService(m, image)
		if err != nil {
			return fmt.Errorf("stepnet: create service: %w", err)
		}
	} else {
		cfg, err := s.Config()
		if err != nil {
			s.Close()
			return fmt.Errorf("stepnet: query service config: %w", err)
		}
		// Windows paths are case-insensitive: a different casing of the same
		// file must not restart the driver (that drops its policy). A quoted
		// old entry still differs and is rewritten.
		if !strings.EqualFold(cfg.BinaryPathName, image) {
			// A running driver keeps its old image until restarted: stop it first.
			if err := stopAndWait(s); err != nil {
				s.Close()
				return err
			}
			// Change only the binary path: mgr.UpdateConfig also writes fields
			// (description, delayed start) that kernel driver services reject.
			p, perr := windows.UTF16PtrFromString(image)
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

// imagePath is the service ImagePath for a driver file: the NT form \??\C:\...,
// never quoted. A kernel driver's ImagePath is a file name, not a command line, so
// quotes (which mgr.CreateService adds to any path with a space, such as
// C:\Program Files\...) make the driver fail to start with ERROR_INVALID_NAME.
func imagePath(sysPath string) string {
	p := strings.Trim(sysPath, `"`)
	if strings.HasPrefix(p, `\??\`) || strings.HasPrefix(strings.ToLower(p), `\systemroot\`) {
		return p
	}
	return `\??\` + p
}

// createDriverService creates the kernel driver service with image as its ImagePath,
// written as given (mgr.CreateService would quote it).
func createDriverService(m *mgr.Mgr, image string) (*mgr.Service, error) {
	name, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return nil, err
	}
	display, err := windows.UTF16PtrFromString("StepSecurity network driver")
	if err != nil {
		return nil, err
	}
	bin, err := windows.UTF16PtrFromString(image)
	if err != nil {
		return nil, err
	}
	// Dependencies is a double-NUL terminated list (UTF16PtrFromString refuses NULs).
	deps := &[]uint16{'B', 'F', 'E', 0, 0}[0]
	h, err := windows.CreateService(m.Handle, name, display, windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_KERNEL_DRIVER, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL,
		bin, nil, nil, deps, nil, nil)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: ServiceName, Handle: h}, nil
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
