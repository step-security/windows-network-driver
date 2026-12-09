//go:build windows

package stepnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Client is an open handle to \\.\StepNet. Methods are safe for concurrent use.
type Client struct {
	mu sync.Mutex
	h  windows.Handle
}

// Open opens the driver's control device. The caller must run as SYSTEM.
func Open() (*Client, error) {
	p, err := windows.UTF16PtrFromString(DevicePath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("stepnet: open %s: %w", DevicePath, err)
	}
	c := &Client{h: h}
	v, err := c.Version()
	if err != nil {
		c.Close()
		return nil, err
	}
	if v != ProtocolVersion {
		c.Close()
		return nil, fmt.Errorf("stepnet: driver protocol %d, client %d", v, ProtocolVersion)
	}
	return c, nil
}

// Close closes the handle. It does not reset the driver's policy; call Reset first.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h == 0 {
		return nil
	}
	err := windows.CloseHandle(c.h)
	c.h = 0
	return err
}

func (c *Client) ioctl(code uint32, in []byte, out []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h == 0 {
		return 0, errors.New("stepnet: client closed")
	}
	var inPtr, outPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
	if len(out) > 0 {
		outPtr = &out[0]
	}
	var n uint32
	err := windows.DeviceIoControl(c.h, code, inPtr, uint32(len(in)), outPtr, uint32(len(out)), &n, nil)
	if err != nil {
		return 0, fmt.Errorf("stepnet: ioctl %#x: %w", code, err)
	}
	return int(n), nil
}

// Version returns the driver's protocol version.
func (c *Client) Version() (uint32, error) {
	var v uint32
	b := (*[4]byte)(unsafe.Pointer(&v))[:]
	if _, err := c.ioctl(ioctlGetVersion, nil, b); err != nil {
		return 0, err
	}
	return v, nil
}

// SetConfig sets mode, flags, lease and the client's own PID (always allowed).
func (c *Client) SetConfig(cfg Config) error {
	b, err := encodeConfig(cfg)
	if err != nil {
		return err
	}
	_, err = c.ioctl(ioctlSetConfig, b, nil)
	return err
}

// Reset clears rules, names and proxies and returns to observe mode.
func (c *Client) Reset() error {
	_, err := c.ioctl(ioctlReset, nil, nil)
	return err
}

// AddRules appends address rules.
func (c *Client) AddRules(rules ...Rule) error {
	for len(rules) > 0 {
		n := len(rules)
		if n > 1024 {
			n = 1024
		}
		b, err := encodeRules(rules[:n])
		if err != nil {
			return err
		}
		if _, err := c.ioctl(ioctlAddRules, b, nil); err != nil {
			return err
		}
		rules = rules[n:]
	}
	return nil
}

// SetRules replaces all address rules in one step (no window with a partial list).
func (c *Client) SetRules(rules ...Rule) error {
	if len(rules) > MaxRules {
		return fmt.Errorf("stepnet: %d rules, max %d", len(rules), MaxRules)
	}
	b, err := encodeRules(rules)
	if err != nil {
		return err
	}
	_, err = c.ioctl(ioctlSetRules, b, nil)
	return err
}

// Apply sets the parts of the policy p names in one step: they all take effect
// together, or (on any error) none does and the policy in force stays.
func (c *Client) Apply(p Policy) error {
	b, err := encodePolicy(p)
	if err != nil {
		return err
	}
	_, err = c.ioctl(ioctlApply, b, nil)
	return err
}

// Reauthorize applies the current policy to open connections: flows whose name
// is now denied are aborted, and Windows re-checks every open connection's
// address. Call it after changing rules or names.
func (c *Client) Reauthorize() error {
	_, err := c.ioctl(ioctlReauth, nil, nil)
	return err
}

// SetNames replaces the allowed host names.
func (c *Client) SetNames(names []Name) error {
	b, err := encodeNames(names)
	if err != nil {
		return err
	}
	_, err = c.ioctl(ioctlSetNames, b, nil)
	return err
}

// SetProxies replaces the explicit proxy endpoints whose requests are read.
func (c *Client) SetProxies(proxies []netip.AddrPort) error {
	b, err := encodeProxies(proxies)
	if err != nil {
		return err
	}
	_, err = c.ioctl(ioctlSetProxies, b, nil)
	return err
}

// Heartbeat renews the lease.
func (c *Client) Heartbeat() error {
	_, err := c.ioctl(ioctlHeartbeat, nil, nil)
	return err
}

// ReadEvents returns the events queued in the driver (at most 256 per call).
func (c *Client) ReadEvents() ([]Event, error) {
	buf := make([]byte, 256*sizeEvent)
	n, err := c.ioctl(ioctlReadEvents, nil, buf)
	if err != nil {
		return nil, err
	}
	return decodeEvents(buf[:n]), nil
}

// Stats returns the driver counters.
func (c *Client) Stats() (Stats, error) {
	var s Stats
	b := unsafe.Slice((*byte)(unsafe.Pointer(&s)), unsafe.Sizeof(s))
	_, err := c.ioctl(ioctlGetStats, nil, b)
	return s, err
}

// Run renews the lease every heartbeat interval and delivers events to fn
// until ctx ends. Heartbeats run on their own goroutine so a slow fn can never
// let the lease expire. Each poll drains at most maxBatchesPerPoll batches.
// Errors are passed to onErr (may be nil).
func (c *Client) Run(ctx context.Context, heartbeat, poll time.Duration, fn func([]Event), onErr func(error)) {
	report := func(err error) {
		if err != nil && onErr != nil {
			onErr(err)
		}
	}
	go func() {
		t := time.NewTicker(heartbeat)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				report(c.Heartbeat())
			}
		}
	}()
	const maxBatchesPerPoll = 8
	pt := time.NewTicker(poll)
	defer pt.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pt.C:
			for i := 0; i < maxBatchesPerPoll; i++ {
				evs, err := c.ReadEvents()
				if err != nil {
					report(err)
					break
				}
				if len(evs) > 0 {
					fn(evs)
				}
				if len(evs) < 256 {
					break
				}
			}
		}
	}
}
