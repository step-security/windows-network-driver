// Package stepnet is the user-mode client for stepnet.sys, the StepSecurity
// WFP callout driver. It is shared by agent-windows (Harden-Runner) and the
// on-device firewall.
//
// protocol.go mirrors driver/stepnet_shared.h byte for byte. It builds on every
// OS so the encoding can be unit tested anywhere; the device calls live in
// client_windows.go.
package stepnet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf16"
)

// ProtocolVersion must equal STEPNET_PROTOCOL_VERSION in stepnet_shared.h.
const ProtocolVersion = 4

// DevicePath is the user-mode path of the driver's control device.
const DevicePath = `\\.\StepNet`

const deviceType = 0x8053

func ctlCode(fn uint32) uint32 { return deviceType<<16 | (0x800+fn)<<2 } // METHOD_BUFFERED, FILE_ANY_ACCESS

var (
	ioctlGetVersion = ctlCode(0)
	ioctlSetConfig  = ctlCode(1)
	ioctlReset      = ctlCode(2)
	ioctlAddRules   = ctlCode(3)
	ioctlSetNames   = ctlCode(4)
	ioctlSetProxies = ctlCode(5)
	ioctlHeartbeat  = ctlCode(6)
	ioctlReadEvents = ctlCode(7)
	ioctlGetStats   = ctlCode(8)
	ioctlSetRules   = ctlCode(9)
	ioctlReauth     = ctlCode(10)
	ioctlApply      = ctlCode(11)
)

// STEPNET_POLICY.Parts
const (
	applyConfig      = 0x1
	applyRules       = 0x2
	applyRulesAppend = 0x4
	applyNames       = 0x8
	applyProxies     = 0x10
)

// Mode is the driver's enforcement mode.
type Mode uint32

const (
	ModeObserve   Mode = 0 // report only
	ModeAllowlist Mode = 1 // block unless allowed (block mode)
	ModeDenylist  Mode = 2 // allow unless a block rule or a NameBlock name matches
)

// Config flags.
const (
	// FlagCheckNames reads TLS SNI / HTTP Host on 443/80. Allowlist: the name must be
	// allowed. Denylist: a NameBlock name is dropped, unreadable names pass.
	FlagCheckNames uint32 = 0x1
	// FlagInspectDNS (denylist) reads outbound DNS queries on UDP and TCP 53. A
	// NameBlock name gets an NXDOMAIN answer from the driver (UDP) or a dropped
	// connection (TCP); other queries go to their server untouched.
	FlagInspectDNS uint32 = 0x2
	// FlagMatchEventsOnly reports only blocks and NameBlock / NameAudit matches.
	FlagMatchEventsOnly uint32 = 0x4
)

const (
	familyV4 = 2
	familyV6 = 23

	ruleAllow = 1
	ruleBlock = 2

	ruleFlagIPOnly = 0x1

	MaxRules   = 16384
	MaxNames   = 65536
	MaxProxies = 16
	nameLen    = 256
	pathChars  = 128
)

// Event types, verdicts, reasons and name kinds (see stepnet_shared.h).
const (
	EventConnect = 1
	EventName    = 2

	VerdictAllowed = 0
	VerdictBlocked = 1

	ReasonNone         = 0
	ReasonAllowRule    = 1
	ReasonNoRule       = 2
	ReasonBlockRule    = 3
	ReasonNameDenied   = 4
	ReasonUnsupported  = 5
	ReasonProxy        = 6
	ReasonLeaseExpired = 7
	ReasonNameAllowed  = 8
	ReasonCapacity     = 9  // inspection needed but no capacity / memory
	ReasonNoName       = 10 // inspected flow carried no readable name
	ReasonNameBlocked  = 11 // denylist: a NameBlock name matched
	ReasonNameGlobal   = 12 // denylist: a global-blocklist NameBlock name matched
	ReasonNameAudited  = 13 // denylist: a NameAudit name matched (allowed)
	// ReasonBatchDropped: an allowed DNS query sent in one batch with a blocked one;
	// the driver drops the batch as a whole, so this query was dropped too.
	ReasonBatchDropped = 14

	NameNone          = 0
	NameTLSSNI        = 1
	NameHTTPHost      = 2
	NameProxyConnect  = 3
	NameProxyAbsolute = 4
	NameProxyOpaque   = 5
	NameDNS           = 6 // DNS query over UDP; TargetPort is the query type
	NameDNSTCP        = 7 // DNS query over TCP; TargetPort is the query type
)

// Config is STEPNET_CONFIG.
type Config struct {
	Mode     Mode
	Flags    uint32
	Lease    time.Duration // 0 = no lease
	AgentPID uint32
}

type wireConfig struct {
	Version  uint32
	Mode     uint32
	Flags    uint32
	LeaseMs  uint32
	AgentPid uint64
}

// Rule is one address rule (STEPNET_RULE).
type Rule struct {
	Prefix   netip.Prefix // a host is /32 or /128
	Port     uint16       // 0 = any
	Protocol uint8        // 6 TCP, 17 UDP, 0 = any
	Block    bool         // false = allow
	// IPOnly marks an explicit IP/CIDR allow rule: 443/80 flows to it need no
	// name. Leave it false for addresses learned by resolving an allowed name:
	// with FlagCheckNames those flows must carry an allowed TLS SNI / HTTP Host.
	IPOnly bool
}

type wireRule struct {
	Family    uint16
	PrefixLen uint8
	Action    uint8
	Port      uint16
	Protocol  uint8
	Flags     uint8
	Addr      [16]byte
}

// NameAction is what a name entry does (STEPNET_NAME.Action).
type NameAction uint8

const (
	NameAllow  NameAction = 0 // allowlist mode: an allowed name
	NameBlock  NameAction = 1 // denylist mode: blocked
	NameAudit  NameAction = 2 // denylist mode: allowed and reported
	NameExempt NameAction = 3 // denylist mode: never blocked (wins over NameBlock)
)

const nameFlagGlobal = 0x1

// Name is one name entry (STEPNET_NAME): "example.com" or "*.example.com"
// (subdomains only, never example.com itself). When several entries match,
// NameExempt wins, then a Global NameBlock, then NameBlock, then NameAudit.
type Name struct {
	Name   string
	Port   uint16 // 0 = any; DNS queries match only Port 0 entries
	Action NameAction
	Global bool // from the global blocklist (reported as ReasonNameGlobal)
}

type wireName struct {
	Port     uint16
	Action   uint8
	Flags    uint8
	Len      uint16
	Reserved uint16
	Name     [nameLen]byte
}

type wireProxy struct {
	Family uint16
	Port   uint16
	Addr   [16]byte
}

type wireEvent struct {
	Type       uint16
	Verdict    uint16
	Reason     uint32
	Pid        uint64
	Time       int64
	Family     uint16
	Protocol   uint16
	RemotePort uint16
	LocalPort  uint16
	RemoteAddr [16]byte
	TargetPort uint16
	NameKind   uint16
	Seq        uint32
	Name       [nameLen]byte
	Path       [pathChars]uint16
}

// Stats is STEPNET_STATS.
type Stats struct {
	Connects       uint64
	Blocks         uint64
	NameEvents     uint64
	EventsDropped  uint64
	LeaseExpiries  uint64
	FlowsInspected uint64
	DNSQueries     uint64 // DNS queries read (UDP and TCP)
	DNSBlocked     uint64 // answered NXDOMAIN / connection dropped
	ActiveFlows    uint64 // flow contexts allocated now
	// DNSBatchDropped: allowed DNS queries dropped because a blocked one was sent
	// in the same batch (see ReasonBatchDropped).
	DNSBatchDropped uint64
	Mode            uint32
	LeaseExpired    uint32
}

// Event is one decoded STEPNET_EVENT.
type Event struct {
	Type       uint16
	Blocked    bool
	Reason     uint32
	PID        uint32
	Time       time.Time
	Protocol   uint8
	Remote     netip.AddrPort // socket peer (the proxy for proxied requests)
	LocalPort  uint16
	TargetPort uint16 // name events: port of the named target
	NameKind   uint16
	Name       string // SNI / Host / proxy target ("" for connect events)
	Path       string // tail of the process image path
	Seq        uint32
}

var (
	sizeConfig = binary.Size(wireConfig{})
	sizeRule   = binary.Size(wireRule{})
	sizeName   = binary.Size(wireName{})
	sizeProxy  = binary.Size(wireProxy{})
	sizeEvent  = binary.Size(wireEvent{})
	sizeStats  = binary.Size(Stats{})
	sizePolicy = binary.Size(wirePolicy{})
)

// wirePolicy is STEPNET_POLICY (the header of IOCTL_STEPNET_APPLY_POLICY).
type wirePolicy struct {
	Version    uint32
	Parts      uint32
	RuleCount  uint32
	NameCount  uint32
	ProxyCount uint32
	Reserved   uint32
	Config     wireConfig
}

// RulesChange says what Policy.Rules does to the rules the driver holds.
type RulesChange int

const (
	RulesKeep    RulesChange = iota // Rules is ignored; the rules held stay
	RulesReplace                    // the rules held are replaced by Rules (none: no rules)
	RulesAppend                     // Rules are added to the rules held
)

// Policy is one IOCTL_STEPNET_APPLY_POLICY call. Every part it sets takes effect
// at once, or none does: on any error the policy the driver held stays in force.
type Policy struct {
	Config      *Config // nil: keep
	RulesChange RulesChange
	Rules       []Rule
	SetNames    bool // replace the names with Names (none: no names)
	Names       []Name
	SetProxies  bool // replace the proxies with Proxies
	Proxies     []netip.AddrPort
}

func encodePolicy(p Policy) ([]byte, error) {
	var h wirePolicy
	h.Version = ProtocolVersion
	var body bytes.Buffer
	if p.Config != nil {
		b, err := encodeConfig(*p.Config)
		if err != nil {
			return nil, err
		}
		h.Parts |= applyConfig
		_ = binary.Read(bytes.NewReader(b), binary.LittleEndian, &h.Config)
	}
	switch p.RulesChange {
	case RulesKeep:
		if len(p.Rules) != 0 {
			return nil, fmt.Errorf("stepnet: %d rules with RulesKeep", len(p.Rules))
		}
	case RulesReplace, RulesAppend:
		if len(p.Rules) > MaxRules {
			return nil, fmt.Errorf("stepnet: %d rules, max %d", len(p.Rules), MaxRules)
		}
		b, err := encodeRules(p.Rules)
		if err != nil {
			return nil, err
		}
		h.Parts |= applyRules
		if p.RulesChange == RulesAppend {
			h.Parts = h.Parts&^applyRules | applyRulesAppend
		}
		h.RuleCount = uint32(len(p.Rules))
		body.Write(b)
	default:
		return nil, fmt.Errorf("stepnet: unknown RulesChange %d", p.RulesChange)
	}
	if p.SetNames {
		b, err := encodeNames(p.Names)
		if err != nil {
			return nil, err
		}
		h.Parts |= applyNames
		h.NameCount = uint32(len(p.Names))
		body.Write(b)
	} else if len(p.Names) != 0 {
		return nil, fmt.Errorf("stepnet: %d names without SetNames", len(p.Names))
	}
	if p.SetProxies {
		b, err := encodeProxies(p.Proxies)
		if err != nil {
			return nil, err
		}
		h.Parts |= applyProxies
		h.ProxyCount = uint32(len(p.Proxies))
		body.Write(b)
	} else if len(p.Proxies) != 0 {
		return nil, fmt.Errorf("stepnet: %d proxies without SetProxies", len(p.Proxies))
	}
	return append(encode(h), body.Bytes()...), nil
}

func encode(v any) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, v)
	return b.Bytes()
}

// maxLease is the largest lease the driver can represent (uint32 milliseconds).
const maxLease = time.Duration(1<<32-1) * time.Millisecond

func encodeConfig(c Config) ([]byte, error) {
	if c.Lease < 0 || (c.Lease > 0 && c.Lease < time.Millisecond) || c.Lease > maxLease {
		return nil, fmt.Errorf("stepnet: lease %v out of range (0 = none, else 1ms..%v)", c.Lease, maxLease)
	}
	if c.Mode > ModeDenylist {
		return nil, fmt.Errorf("stepnet: unknown mode %d", c.Mode)
	}
	return encode(wireConfig{
		Version:  ProtocolVersion,
		Mode:     uint32(c.Mode),
		Flags:    c.Flags,
		LeaseMs:  uint32(c.Lease / time.Millisecond),
		AgentPid: uint64(c.AgentPID),
	}), nil
}

func encodeRules(rules []Rule) ([]byte, error) {
	out := make([]wireRule, 0, len(rules))
	for _, r := range rules {
		if !r.Prefix.IsValid() {
			return nil, fmt.Errorf("stepnet: invalid prefix in rule %+v", r)
		}
		p := r.Prefix.Masked()
		a := p.Addr().Unmap()
		w := wireRule{PrefixLen: uint8(p.Bits()), Port: r.Port, Protocol: r.Protocol, Action: ruleAllow}
		if r.Block {
			w.Action = ruleBlock
		}
		if r.IPOnly && !r.Block {
			w.Flags = ruleFlagIPOnly
		}
		if a.Is4() {
			w.Family = familyV4
			if p.Addr().Is4In6() {
				bits := p.Bits() - 96
				if bits < 0 {
					bits = 0
				}
				w.PrefixLen = uint8(bits)
			}
			v := a.As4()
			copy(w.Addr[:], v[:])
		} else {
			w.Family = familyV6
			v := a.As16()
			copy(w.Addr[:], v[:])
		}
		out = append(out, w)
	}
	return encode(out), nil
}

// NormalizeName lower-cases a host name and strips one trailing dot.
func NormalizeName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// ValidName reports whether a normalized name is accepted by the driver: host
// characters (a-z 0-9 - _ . :), no empty labels, at most 255 bytes, and "*." only
// as a prefix. Callers drop other names instead of failing the whole list.
func ValidName(s string) bool {
	if s == "" || len(s) >= nameLen {
		return false
	}
	host := strings.TrimPrefix(s, "*.")
	if host == "" || host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// ValidateNames reports the first entry SetNames would reject, so a caller can
// check a whole policy before changing anything in the driver.
func ValidateNames(names []Name) error {
	_, err := encodeNames(names)
	return err
}

func encodeNames(names []Name) ([]byte, error) {
	if len(names) > MaxNames {
		return nil, fmt.Errorf("stepnet: %d names, max %d", len(names), MaxNames)
	}
	out := make([]wireName, 0, len(names))
	for _, n := range names {
		s := NormalizeName(n.Name)
		if !ValidName(s) {
			return nil, fmt.Errorf("stepnet: bad name %q", n.Name)
		}
		if n.Action > NameExempt {
			return nil, fmt.Errorf("stepnet: bad action %d for %q", n.Action, n.Name)
		}
		w := wireName{Port: n.Port, Action: uint8(n.Action), Len: uint16(len(s))}
		if n.Global {
			w.Flags = nameFlagGlobal
		}
		copy(w.Name[:], s)
		out = append(out, w)
	}
	return encode(out), nil
}

func encodeProxies(proxies []netip.AddrPort) ([]byte, error) {
	if len(proxies) > MaxProxies {
		return nil, fmt.Errorf("stepnet: %d proxies, max %d", len(proxies), MaxProxies)
	}
	out := make([]wireProxy, 0, len(proxies))
	for _, p := range proxies {
		if !p.IsValid() || p.Port() == 0 {
			return nil, fmt.Errorf("stepnet: invalid proxy endpoint %v", p)
		}
		a := p.Addr().Unmap()
		w := wireProxy{Port: p.Port()}
		if a.Is4() {
			w.Family = familyV4
			v := a.As4()
			copy(w.Addr[:], v[:])
		} else {
			w.Family = familyV6
			v := a.As16()
			copy(w.Addr[:], v[:])
		}
		out = append(out, w)
	}
	return encode(out), nil
}

// FILETIME epoch (1601) to Unix epoch, in 100 ns units.
const filetimeUnixOffset = 116444736000000000

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func decodeEvents(b []byte) []Event {
	n := len(b) / sizeEvent
	events := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		var w wireEvent
		if err := binary.Read(bytes.NewReader(b[i*sizeEvent:(i+1)*sizeEvent]), binary.LittleEndian, &w); err != nil {
			break
		}
		var addr netip.Addr
		if w.Family == familyV4 {
			addr = netip.AddrFrom4([4]byte(w.RemoteAddr[:4]))
		} else {
			addr = netip.AddrFrom16(w.RemoteAddr)
		}
		path := w.Path[:]
		for j, c := range path {
			if c == 0 {
				path = path[:j]
				break
			}
		}
		events = append(events, Event{
			Type:       w.Type,
			Blocked:    w.Verdict == VerdictBlocked,
			Reason:     w.Reason,
			PID:        uint32(w.Pid),
			Time:       time.Unix(0, (w.Time-filetimeUnixOffset)*100).UTC(),
			Protocol:   uint8(w.Protocol),
			Remote:     netip.AddrPortFrom(addr, w.RemotePort),
			LocalPort:  w.LocalPort,
			TargetPort: w.TargetPort,
			NameKind:   w.NameKind,
			Name:       cString(w.Name[:]),
			Path:       string(utf16.Decode(path)),
			Seq:        w.Seq,
		})
	}
	return events
}

// Process returns the executable file name from Path ("" if unknown).
func (e Event) Process() string {
	p := e.Path
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

// IsDNS reports whether the event is a DNS query (TargetPort is then the query type).
func (e Event) IsDNS() bool { return e.NameKind == NameDNS || e.NameKind == NameDNSTCP }

// ViaProxy reports whether the event is a request read from a proxy connection.
func (e Event) ViaProxy() bool {
	return e.NameKind == NameProxyConnect || e.NameKind == NameProxyAbsolute || e.NameKind == NameProxyOpaque
}
