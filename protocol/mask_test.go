package protocol

import (
	"net"
	"testing"
	"time"
)

func TestMaskDefaults(t *testing.T) {
	m := DefaultMask()
	if m.PadMin > m.PadMax || m.JitMin > m.JitMax {
		t.Fatalf("range inverted: %+v", m)
	}
	if m.PadMin < 0 || m.PadMax > 1200 {
		t.Fatalf("pad out of bounds: %+v", m)
	}
	if m.KeepAlive <= 0 || m.Idle <= 0 || m.KeepAlive >= m.Idle {
		t.Fatalf("timings: %+v", m)
	}
}

func TestMaskPadAndJitterBounds(t *testing.T) {
	m := Mask{PadMin: 10, PadMax: 20, JitMin: 5 * time.Millisecond, JitMax: 9 * time.Millisecond}
	seen := map[int]bool{}
	for i := 0; i < 500; i++ {
		p := m.Pad()
		if p < 10 || p > 20 {
			t.Fatalf("pad %d out of range", p)
		}
		seen[p] = true
		j := m.Jitter()
		if j < 5*time.Millisecond || j > 9*time.Millisecond {
			t.Fatalf("jitter %v out of range", j)
		}
	}
	if len(seen) < 2 {
		t.Fatal("pad not random")
	}
	fixed := Mask{PadMin: 7, PadMax: 7, JitMin: 0, JitMax: 0}
	if fixed.Pad() != 7 || fixed.Jitter() != 0 {
		t.Fatal("fixed value must be returned as-is")
	}
}

func TestFrontForIP(t *testing.T) {
	cases := map[string]string{
		"192.168.204.128": "192-168-204-128.sslip.io",
		"10.0.0.7":        "10-0-0-7.sslip.io",
	}
	for in, want := range cases {
		if got := FrontForIP(net.ParseIP(in)); got != want {
			t.Fatalf("FrontForIP(%s)=%q want %q", in, got, want)
		}
	}
	if got := FrontForIP(net.ParseIP("fd00::1")); got != "" {
		t.Fatalf("ipv6 must return empty, got %q", got)
	}
}
