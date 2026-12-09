//go:build windows

// stepnetctl is a small test tool for stepnet.sys: load the driver, push a
// policy and print events. It is used for lab validation, not shipped.
//
//	stepnetctl load C:\stepnet\stepnet.sys
//	stepnetctl watch -mode allowlist -allow 10.0.0.0/8 -name github.com -name *.github.com -check-names -proxy 10.0.1.5:3128
//	stepnetctl watch -mode denylist -inspect-dns -check-names -block-name *.example.org -audit-name example.net -exempt-name ok.example.org
//	stepnetctl policy -block-name *.example.org   (replace names/rules while watch runs, then re-check open connections)
//	stepnetctl stats | reset | reauth | unload
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/step-security/windows-network-driver/stepnet"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die(fmt.Errorf("usage: stepnetctl load <sys> | unload | watch [flags] | stats | reset"))
	}
	switch os.Args[1] {
	case "load":
		if len(os.Args) < 3 {
			die(fmt.Errorf("usage: stepnetctl load <path to stepnet.sys>"))
		}
		if err := stepnet.Load(os.Args[2]); err != nil {
			die(err)
		}
		fmt.Println("loaded")
	case "unload":
		if err := stepnet.Unload(); err != nil {
			die(err)
		}
		fmt.Println("unloaded")
	case "stats", "reset", "reauth":
		c, err := stepnet.Open()
		if err != nil {
			die(err)
		}
		defer c.Close()
		if os.Args[1] == "reset" {
			if err := c.Reset(); err != nil {
				die(err)
			}
		}
		if os.Args[1] == "reauth" {
			if err := c.Reauthorize(); err != nil {
				die(err)
			}
		}
		s, err := c.Stats()
		if err != nil {
			die(err)
		}
		fmt.Printf("%+v\n", s)
	case "watch":
		watch(os.Args[2:])
	case "policy":
		policy(os.Args[2:])
	default:
		die(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}

func watch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	mode := fs.String("mode", "observe", "observe | allowlist | denylist")
	checkNames := fs.Bool("check-names", false, "allowlist: check SNI / Host on 443/80")
	lease := fs.Duration("lease", 15*time.Second, "lease (0 = none)")
	inspectDNS := fs.Bool("inspect-dns", false, "denylist: read DNS queries; blocked names get NXDOMAIN")
	matchOnly := fs.Bool("match-events-only", false, "report only blocks and block/audit name matches")
	var allow, resolved, block, names, proxies, blockNames, globalNames, auditNames, exemptNames multi
	fs.Var(&blockNames, "block-name", "denylist: blocked name (repeatable)")
	fs.Var(&globalNames, "global-name", "denylist: global-blocklist name (repeatable)")
	fs.Var(&auditNames, "audit-name", "denylist: audited name (repeatable)")
	fs.Var(&exemptNames, "exempt-name", "denylist: exempt name (repeatable)")

	fs.Var(&allow, "allow", "explicit IP-only allow prefix[:port] (repeatable), e.g. 10.0.0.0/8 or 1.2.3.4/32:443")
	fs.Var(&resolved, "allow-resolved", "allow prefix[:port] learned from a name: 443/80 need an allowed name (repeatable)")
	fs.Var(&block, "block", "block prefix[:port] (repeatable)")
	fs.Var(&names, "name", "allowed host name (repeatable), e.g. github.com or *.github.com")
	fs.Var(&proxies, "proxy", "explicit proxy ip:port (repeatable)")
	_ = fs.Parse(args)

	c, err := stepnet.Open()
	if err != nil {
		die(err)
	}
	defer c.Close()
	m, ok := map[string]stepnet.Mode{"observe": stepnet.ModeObserve, "allowlist": stepnet.ModeAllowlist, "denylist": stepnet.ModeDenylist}[*mode]
	if !ok {
		die(fmt.Errorf("unknown -mode %q", *mode))
	}
	var rules []stepnet.Rule
	parse := func(list []string, blockRule, ipOnly bool) {
		for _, s := range list {
			var port uint16
			if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") && strings.Contains(s, "/") {
				v, err := strconv.ParseUint(s[i+1:], 10, 16)
				if err != nil || v == 0 {
					die(fmt.Errorf("bad port in %q", s))
				}
				port = uint16(v)
				s = s[:i]
			}
			p, err := netip.ParsePrefix(s)
			if err != nil {
				die(err)
			}
			rules = append(rules, stepnet.Rule{Prefix: p, Port: port, Block: blockRule, IPOnly: ipOnly})
		}
	}
	parse(allow, false, true)
	parse(resolved, false, false)
	parse(block, true, false)
	var ps []netip.AddrPort
	for _, p := range proxies {
		ap, err := netip.ParseAddrPort(p)
		if err != nil {
			die(err)
		}
		ps = append(ps, ap)
	}
	if err := c.Reset(); err != nil {
		die(err)
	}
	if len(rules) > 0 {
		if err := c.AddRules(rules...); err != nil {
			die(err)
		}
	}
	var ns []stepnet.Name
	for _, n := range names {
		ns = append(ns, stepnet.Name{Name: n})
	}
	for _, n := range blockNames {
		ns = append(ns, stepnet.Name{Name: n, Action: stepnet.NameBlock})
	}
	for _, n := range globalNames {
		ns = append(ns, stepnet.Name{Name: n, Action: stepnet.NameBlock, Global: true})
	}
	for _, n := range auditNames {
		ns = append(ns, stepnet.Name{Name: n, Action: stepnet.NameAudit})
	}
	for _, n := range exemptNames {
		ns = append(ns, stepnet.Name{Name: n, Action: stepnet.NameExempt})
	}
	if err := c.SetNames(ns); err != nil {
		die(err)
	}
	if err := c.SetProxies(ps); err != nil {
		die(err)
	}
	var flags uint32
	if *checkNames {
		flags |= stepnet.FlagCheckNames
	}
	if *inspectDNS {
		flags |= stepnet.FlagInspectDNS
	}
	if *matchOnly {
		flags |= stepnet.FlagMatchEventsOnly
	}
	if err := c.SetConfig(stepnet.Config{Mode: m, Flags: flags, Lease: *lease, AgentPID: uint32(os.Getpid())}); err != nil {
		die(err)
	}
	fmt.Printf("watching (mode=%s rules=%d names=%d proxies=%d); Ctrl+C resets the driver\n", *mode, len(rules), len(ns), len(ps))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c.Run(ctx, 2*time.Second, 100*time.Millisecond, func(evs []stepnet.Event) {
		for _, e := range evs {
			verdict := "allow"
			if e.Blocked {
				verdict = "BLOCK"
			}
			if e.Type == stepnet.EventConnect {
				fmt.Printf("%s #%d connect %-5s pid=%d %s proto=%d reason=%d %s\n", e.Time.Format(time.RFC3339Nano), e.Seq, verdict, e.PID, e.Remote, e.Protocol, e.Reason, e.Process())
			} else {
				fmt.Printf("%s #%d name    %-5s pid=%d %s kind=%d target=%s:%d reason=%d %s\n", e.Time.Format(time.RFC3339Nano), e.Seq, verdict, e.PID, e.Remote, e.NameKind, e.Name, e.TargetPort, e.Reason, e.Process())
			}
		}
	}, func(err error) { fmt.Fprintln(os.Stderr, err) })
	_ = c.Reset()
	fmt.Println("reset")
}

// policy replaces names and rules on a driver another stepnetctl watch is running,
// then asks the driver to re-check open connections.
func policy(args []string) {
	fs := flag.NewFlagSet("policy", flag.ExitOnError)
	var allow, block, names, blockNames, globalNames, auditNames, exemptNames multi
	fs.Var(&allow, "allow", "explicit IP-only allow prefix (repeatable)")
	fs.Var(&block, "block", "block prefix (repeatable)")
	fs.Var(&names, "name", "allowed host name (repeatable)")
	fs.Var(&blockNames, "block-name", "denylist: blocked name (repeatable)")
	fs.Var(&globalNames, "global-name", "denylist: global-blocklist name (repeatable)")
	fs.Var(&auditNames, "audit-name", "denylist: audited name (repeatable)")
	fs.Var(&exemptNames, "exempt-name", "denylist: exempt name (repeatable)")
	_ = fs.Parse(args)
	var rules []stepnet.Rule
	for _, list := range []struct {
		l     []string
		block bool
	}{{allow, false}, {block, true}} {
		for _, v := range list.l {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				die(err)
			}
			rules = append(rules, stepnet.Rule{Prefix: p, Block: list.block, IPOnly: !list.block})
		}
	}
	var ns []stepnet.Name
	add := func(l []string, a stepnet.NameAction, global bool) {
		for _, n := range l {
			ns = append(ns, stepnet.Name{Name: n, Action: a, Global: global})
		}
	}
	add(names, stepnet.NameAllow, false)
	add(blockNames, stepnet.NameBlock, false)
	add(globalNames, stepnet.NameBlock, true)
	add(auditNames, stepnet.NameAudit, false)
	add(exemptNames, stepnet.NameExempt, false)
	// validate everything before the first change: a bad name must not leave
	// the rules replaced and the names unchanged
	if err := stepnet.ValidateNames(ns); err != nil {
		die(err)
	}
	c, err := stepnet.Open()
	if err != nil {
		die(err)
	}
	defer c.Close()
	if err := c.SetRules(rules...); err != nil {
		die(err)
	}
	if err := c.SetNames(ns); err != nil {
		die(err)
	}
	if err := c.Reauthorize(); err != nil {
		die(err)
	}
	fmt.Printf("policy replaced (rules=%d names=%d) and open connections re-checked\n", len(rules), len(ns))
}
