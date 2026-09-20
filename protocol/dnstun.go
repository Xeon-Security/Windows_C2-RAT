package protocol

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	MaxFrag  = 1024   // DNS 패킷당 payload 상한
	maxFrags = 8192   // ~8MiB 메시지 상한 (MaxFrag*8192)
	DNSMagic = 0x4E44 // "DN"
)

var defragTO = 5 * time.Second

// QNAME 한 라벨에 들어가는 12B 헤더 (base32hex 20자)
type TunHdr struct {
	Sid, Seq uint16
	Idx, Tot uint16
	PLen     uint16
}

var b32 = base32.NewEncoding("0123456789ABCDEFGHIJKLMNOPQRSTUV").WithPadding(base32.NoPadding)

func (h TunHdr) Pack() []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], DNSMagic)
	binary.BigEndian.PutUint16(b[2:], h.Sid)
	binary.BigEndian.PutUint16(b[4:], h.Seq)
	binary.BigEndian.PutUint16(b[6:], h.Idx)
	binary.BigEndian.PutUint16(b[8:], h.Tot)
	binary.BigEndian.PutUint16(b[10:], h.PLen)
	return b
}

func (h TunHdr) Name() string { return b32.EncodeToString(h.Pack()) }

func (h *TunHdr) FromName(name string) error {
	label := strings.SplitN(name, ".", 2)[0]
	raw, err := b32.DecodeString(strings.ToUpper(label))
	if err != nil || len(raw) != 12 {
		return fmt.Errorf("bad hdr label %q: %v", label, err)
	}
	if binary.BigEndian.Uint16(raw[0:]) != DNSMagic {
		return fmt.Errorf("bad magic")
	}
	h.Sid = binary.BigEndian.Uint16(raw[2:])
	h.Seq = binary.BigEndian.Uint16(raw[4:])
	h.Idx = binary.BigEndian.Uint16(raw[6:])
	h.Tot = binary.BigEndian.Uint16(raw[8:])
	h.PLen = binary.BigEndian.Uint16(raw[10:])
	return nil
}

// DNS 패킷: [12B 헤더][len][label][0x00 root][QTYPE][QCLASS][RR: name ptr, TXT, IN, TTL0, RDLENGTH, RDATA]
// RDATA = 255B 이하 TXT character-string 연속: [len u8][chunk]...
func FragBuild(txid uint16, isResp bool, hdr TunHdr, payload []byte) []byte {
	if len(payload) > MaxFrag {
		panic("protocol: fragment too large")
	}
	hdr.PLen = uint16(len(payload))
	label := hdr.Name()
	nstr := (len(payload) + 254) / 255
	rdata := len(payload) + nstr
	p := make([]byte, 30+len(label)+rdata)
	o := 0
	binary.BigEndian.PutUint16(p[o:], txid)
	o += 2
	if isResp {
		p[o], p[o+1] = 0x85, 0x80
	} else {
		p[o], p[o+1] = 0x01, 0x00
	}
	o += 2
	p[o], p[o+1] = 0, 1   // QDCOUNT
	p[o+2], p[o+3] = 0, 1 // ANCOUNT
	p[o+4], p[o+5] = 0, 0 // NSCOUNT
	p[o+6], p[o+7] = 0, 0 // ARCOUNT
	o += 8
	p[o] = byte(len(label))
	copy(p[o+1:], label)
	o += 1 + len(label)
	p[o] = 0 // root terminator
	o++
	p[o], p[o+1] = 0, 16  // QTYPE TXT
	p[o+2], p[o+3] = 0, 1 // QCLASS IN
	o += 4
	p[o], p[o+1] = 0xC0, 0x0C                   // RR name → question
	p[o+2], p[o+3] = 0, 16                      // TXT
	p[o+4], p[o+5] = 0, 1                       // IN
	p[o+6], p[o+7], p[o+8], p[o+9] = 0, 0, 0, 0 // TTL
	binary.BigEndian.PutUint16(p[o+10:], uint16(rdata))
	o += 12
	for s := 0; s < len(payload); s += 255 {
		e := s + 255
		if e > len(payload) {
			e = len(payload)
		}
		p[o] = byte(e - s)
		copy(p[o+1:], payload[s:e])
		o += 1 + (e - s)
	}
	return p
}

func FragParse(pkt []byte) (TunHdr, []byte, error) {
	var h TunHdr
	if len(pkt) < 12+1+3 {
		return h, nil, fmt.Errorf("short dns %d", len(pkt))
	}
	if binary.BigEndian.Uint16(pkt[6:8]) < 1 { // ANCOUNT
		return h, nil, fmt.Errorf("no answer")
	}
	nl := int(pkt[12])
	if nl == 0 || nl > 63 || 13+nl >= len(pkt) {
		return h, nil, fmt.Errorf("bad label len %d", nl)
	}
	if err := h.FromName(string(pkt[13 : 13+nl])); err != nil {
		return h, nil, err
	}
	if pkt[13+nl] != 0 {
		return h, nil, fmt.Errorf("bad root label")
	}
	o := 30 + nl // QTYPE/QCLASS(4) + RR fixed 12B
	if o > len(pkt) {
		return h, nil, fmt.Errorf("truncated rr")
	}
	rd := int(binary.BigEndian.Uint16(pkt[o-2:]))
	end := o + rd
	if end > len(pkt) {
		return h, nil, fmt.Errorf("bad rdlen %d", rd)
	}
	var frag []byte
	for o < end {
		s := int(pkt[o])
		o++
		if o+s > end {
			return h, nil, fmt.Errorf("bad txt string len %d", s)
		}
		frag = append(frag, pkt[o:o+s]...)
		o += s
	}
	h.PLen = uint16(len(frag))
	return h, frag, nil
}

type Frag struct {
	Idx, Tot   uint16
	Start, Len int
}

func FragOffsets(n int) []Frag {
	if n <= 0 {
		return nil
	}
	if n > MaxFrag*65535 {
		panic("protocol: message too large")
	}
	nf := (n + MaxFrag - 1) / MaxFrag
	out := make([]Frag, 0, nf)
	for i := 0; i < nf; i++ {
		s := i * MaxFrag
		l := n - s
		if l > MaxFrag {
			l = MaxFrag
		}
		out = append(out, Frag{Idx: uint16(i), Tot: uint16(nf), Start: s, Len: l})
	}
	return out
}

type fragBuf struct {
	tot  int
	recv int
	part [][]byte
	tm   time.Time
}

type Defrag struct {
	mu sync.Mutex
	p  map[uint16]*fragBuf
}

func NewDefrag() *Defrag { return &Defrag{p: map[uint16]*fragBuf{}} }

// Feed: 조각을 모아 완성되면 (메시지, true) 반환. 1조각은 즉시 완성.
func (d *Defrag) Feed(h TunHdr, frag []byte) ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for sid, f := range d.p {
		if time.Since(f.tm) > defragTO {
			delete(d.p, sid)
		}
	}
	if h.Tot <= 1 {
		return frag, true
	}
	if h.Tot > maxFrags {
		return nil, false
	}
	f := d.p[h.Sid]
	// 새 메시지의 Idx=0 도착 + part[0] 미수신 = 이전 버퍼는 frag0 유실 잔여 → 자가 리셋
	// (조각 유실 후 잔여 버퍼가 남으면 이후 모든 다조각 메시지가 혼합 조립으로 영구 파손됨)
	if f != nil && h.Idx == 0 && f.part[0] == nil {
		delete(d.p, h.Sid)
		f = nil
	}
	if f == nil {
		f = &fragBuf{tot: int(h.Tot), part: make([][]byte, int(h.Tot))}
		d.p[h.Sid] = f
	}
	f.tm = time.Now()
	if int(h.Idx) >= f.tot || f.part[h.Idx] != nil {
		return nil, false
	}
	f.part[h.Idx] = frag
	f.recv += len(frag)
	for _, p := range f.part {
		if p == nil {
			return nil, false
		}
	}
	out := make([]byte, 0, f.recv)
	for _, p := range f.part {
		out = append(out, p...)
	}
	delete(d.p, h.Sid)
	return out, true
}
