package protocol

import (
	"math/rand"
	"net"
	"strings"
	"time"
)

// Mask: AmneziaWG 3.1의 S/J 파라미터에 대응하는 위장 셰이핑 설정 (스펙 §6.3)
type Mask struct {
	PadMin, PadMax int
	JitMin, JitMax time.Duration
	Junk           int
	KeepAlive      time.Duration
	Idle           time.Duration
	UA             string
}

func DefaultMask() Mask {
	return Mask{
		PadMin: 64, PadMax: 896,
		JitMin: 40 * time.Millisecond, JitMax: 400 * time.Millisecond,
		Junk:      2,
		KeepAlive: 20 * time.Second,
		Idle:      60 * time.Second,
		UA:        "ReplaySDK/2.4.1 (Windows 10.0.19045; x64)",
	}
}

// Pad: [PadMin, PadMax] 균등 추출. 같으면 고정값.
func (m Mask) Pad() int {
	if m.PadMax <= m.PadMin {
		return m.PadMin
	}
	return m.PadMin + rand.Intn(m.PadMax-m.PadMin+1)
}

func (m Mask) Jitter() time.Duration {
	if m.JitMax <= m.JitMin {
		return m.JitMin
	}
	return m.JitMin + time.Duration(rand.Int63n(int64(m.JitMax-m.JitMin)))
}

// FrontForIP: 192.168.204.128 → "192-168-204-128.sslip.io" (IPv6는 빈 문자열)
func FrontForIP(ip net.IP) string {
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return strings.ReplaceAll(ip.String(), ".", "-") + ".sslip.io"
}
