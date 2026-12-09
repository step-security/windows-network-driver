package stepnet

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
	"unicode/utf16"
)

// Sizes must match the C_ASSERTs in driver/stepnet.c.
func TestWireSizes(t *testing.T) {
	for name, got := range map[string]int{"config": sizeConfig, "rule": sizeRule, "name": sizeName, "proxy": sizeProxy, "event": sizeEvent, "stats": sizeStats} {
		want := map[string]int{"config": 24, "rule": 24, "name": 264, "proxy": 20, "event": 568, "stats": 72}[name]
		if got != want {
			t.Errorf("%s: size %d, want %d", name, got, want)
		}
	}
}

func TestIoctlCodes(t *testing.T) {
	// CTL_CODE(0x8053, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
	if ioctlSetConfig != 0x80532004 {
		t.Fatalf("set config ioctl %#x", ioctlSetConfig)
	}
}

func TestEncodeRules(t *testing.T) {
	b, err := encodeRules([]Rule{
		{Prefix: netip.MustParsePrefix("10.1.2.3/32"), Port: 443, Protocol: 6, IPOnly: true},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Block: true},
		{Prefix: netip.MustParsePrefix("::ffff:1.2.3.4/128")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 3*sizeRule {
		t.Fatalf("len %d", len(b))
	}
	r0 := b[:24]
	if binary.LittleEndian.Uint16(r0[0:]) != familyV4 || r0[2] != 32 || r0[3] != ruleAllow ||
		binary.LittleEndian.Uint16(r0[4:]) != 443 || r0[6] != 6 || r0[7] != ruleFlagIPOnly || r0[8] != 10 || r0[11] != 3 {
		t.Fatalf("rule0 % x", r0)
	}
	r1 := b[24:48]
	if binary.LittleEndian.Uint16(r1[0:]) != familyV6 || r1[2] != 32 || r1[3] != ruleBlock || r1[7] != 0 || r1[8] != 0x20 {
		t.Fatalf("rule1 % x", r1)
	}
	r2 := b[48:]
	if binary.LittleEndian.Uint16(r2[0:]) != familyV4 || r2[2] != 32 || r2[8] != 1 {
		t.Fatalf("rule2 (v4-mapped) % x", r2)
	}
}

func TestEncodeNames(t *testing.T) {
	b, err := encodeNames([]Name{{Name: "GitHub.com."}, {Name: "*.npmjs.org", Port: 443}})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 2*sizeName || string(b[8:18]) != "github.com" || b[18] != 0 ||
		binary.LittleEndian.Uint16(b[264:]) != 443 {
		t.Fatalf("bad names encoding")
	}
	if _, err := encodeNames([]Name{{Name: "."}}); err == nil {
		t.Fatal("empty name accepted")
	}
}

func TestDecodeEvents(t *testing.T) {
	w := wireEvent{Type: EventName, Verdict: VerdictBlocked, Reason: ReasonNameDenied, Pid: 4242,
		Time: filetimeUnixOffset + 10_000_000*1_700_000_000, Family: familyV6, Protocol: 6, RemotePort: 3128,
		TargetPort: 443, NameKind: NameProxyConnect, Seq: 7}
	copy(w.RemoteAddr[:], netip.MustParseAddr("2001:db8::5").AsSlice())
	copy(w.Name[:], "evil.example")
	copy(w.Path[:], utf16.Encode([]rune(`\device\harddiskvolume1\tools\curl.exe`)))
	evs := decodeEvents(append(encode(w), 1, 2, 3)) // trailing partial bytes ignored
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	e := evs[0]
	if !e.Blocked || e.PID != 4242 || e.Name != "evil.example" || e.Process() != "curl.exe" || !e.ViaProxy() ||
		e.Remote != netip.MustParseAddrPort("[2001:db8::5]:3128") || e.TargetPort != 443 ||
		!e.Time.Equal(time.Unix(1_700_000_000, 0)) || e.Seq != 7 {
		t.Fatalf("decoded %+v", e)
	}
}

func TestEncodeConfigValidation(t *testing.T) {
	for _, l := range []time.Duration{-time.Second, time.Microsecond, maxLease + time.Millisecond} {
		if _, err := encodeConfig(Config{Lease: l}); err == nil {
			t.Errorf("lease %v accepted", l)
		}
	}
	b, err := encodeConfig(Config{Mode: ModeAllowlist, Lease: 15 * time.Second, AgentPID: 7})
	if err != nil || binary.LittleEndian.Uint32(b[0:]) != ProtocolVersion || binary.LittleEndian.Uint32(b[12:]) != 15000 {
		t.Fatalf("config % x err %v", b, err)
	}
	if _, err := encodeConfig(Config{Mode: 9}); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestEncodeProxiesValidation(t *testing.T) {
	if _, err := encodeProxies([]netip.AddrPort{{}}); err == nil {
		t.Error("zero AddrPort accepted")
	}
	if _, err := encodeProxies([]netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:0")}); err == nil {
		t.Error("port 0 accepted")
	}
}

func TestNameActions(t *testing.T) {
	b, err := encodeNames([]Name{{Name: "*.evil.com", Action: NameBlock, Global: true}, {Name: "ok.evil.com", Action: NameExempt}})
	if err != nil {
		t.Fatal(err)
	}
	if b[2] != uint8(NameBlock) || b[3] != nameFlagGlobal || binary.LittleEndian.Uint16(b[4:]) != 10 ||
		b[264+2] != uint8(NameExempt) || b[264+3] != 0 {
		t.Fatalf("bad encoding % x", b[:8])
	}
	for _, bad := range []string{"a..com", "*.", "a.*.com", "ex ample.com", "*.*.com", "-"} {
		_, err := encodeNames([]Name{{Name: bad, Action: NameBlock}})
		if bad == "-" {
			if err != nil {
				t.Errorf("%q rejected: %v", bad, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := encodeNames([]Name{{Name: "x.com", Action: 9}}); err == nil {
		t.Error("bad action accepted")
	}
	if !ValidName("_dmarc.example.com") || ValidName("Example.com") {
		t.Error("ValidName")
	}
}
