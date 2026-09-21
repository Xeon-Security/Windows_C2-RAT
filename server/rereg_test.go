package main

import (
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	"rhkwp/protocol"
)

func regOnce(t *testing.T, c *net.UDPConn, host string) (uint16, *protocol.Cipher) {
	t.Helper()
	base, _ := protocol.BaseKey()
	plain, _ := (&protocol.Msg{T: protocol.TReg, Host: host}).Encode()
	ct, _ := base.Seal(plain)
	for _, o := range protocol.FragOffsets(len(ct)) {
		h := protocol.TunHdr{Idx: o.Idx, Tot: o.Tot}
		if _, err := c.Write(protocol.FragBuild(txid(), false, h, ct[o.Start:o.Start+o.Len])); err != nil {
			t.Fatal(err)
		}
	}
	pkt := make([]byte, 4096)
	d := protocol.NewDefrag()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	for {
		n, _, err := c.ReadFromUDP(pkt)
		if err != nil {
			t.Fatalf("wait skey: %v", err)
		}
		h, frag, err := protocol.FragParse(pkt[:n])
		if err != nil || h.Sid != 0 {
			continue
		}
		raw, ok := d.Feed(h, frag)
		if !ok {
			continue
		}
		dec, err := base.Open(raw)
		if err != nil {
			continue
		}
		var m protocol.Msg
		if m.Decode(dec) != nil || m.T != protocol.TSKey {
			continue
		}
		sid64, _ := strconv.ParseUint(m.SID, 16, 16)
		key, _ := base64.StdEncoding.DecodeString(m.K)
		sc, _ := protocol.NewCipher(key)
		return uint16(sid64), sc
	}
}

// 동일 conn 재등록 → sid 재사용, 중복 없음 (skey 유실 재시도 대응)
func TestBootstrapDedup(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	go s.loop()

	c, _ := net.DialUDP("udp4", nil, uc.LocalAddr().(*net.UDPAddr))
	defer c.Close()
	sid1, _ := regOnce(t, c, "FAKE")
	sid2, _ := regOnce(t, c, "FAKE")
	if sid1 != sid2 {
		t.Fatalf("same-conn rereg should reuse sid, got %04x vs %04x", sid1, sid2)
	}
	if got := len(s.machines()); got != 1 {
		t.Fatalf("want 1 machine after rereg, got %d", got)
	}
}

// 다른 conn(다른 머신/NAT) → 별도 sid (충돌 금지)
func TestBootstrapDistinctConns(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	go s.loop()

	c1, _ := net.DialUDP("udp4", nil, uc.LocalAddr().(*net.UDPAddr))
	defer c1.Close()
	c2, _ := net.DialUDP("udp4", nil, uc.LocalAddr().(*net.UDPAddr))
	defer c2.Close()
	sid1, _ := regOnce(t, c1, "FAKE")
	sid2, _ := regOnce(t, c2, "FAKE")
	if sid1 == sid2 {
		t.Fatalf("distinct conns should get distinct sids, both %04x", sid1)
	}
	if got := len(s.machines()); got != 2 {
		t.Fatalf("want 2 machines, got %d", got)
	}
}

// 하트비트 왕복: 클라이언트 hb → 서버 ack
func TestHeartbeatAck(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	go s.loop()

	c, sc, sid := fakeClient(t, s, uc)
	plain, _ := (&protocol.Msg{T: protocol.TBeat, SID: sidHex(sid)}).Encode()
	ct, _ := sc.Seal(plain)
	for _, o := range protocol.FragOffsets(len(ct)) {
		h := protocol.TunHdr{Sid: sid, Idx: o.Idx, Tot: o.Tot}
		if _, err := c.Write(protocol.FragBuild(1, false, h, ct[o.Start:o.Start+o.Len])); err != nil {
			t.Fatal(err)
		}
	}
	pkt := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	d := protocol.NewDefrag()
	for {
		n, _, err := c.ReadFromUDP(pkt)
		if err != nil {
			t.Fatalf("wait hb ack: %v", err)
		}
		h, frag, err := protocol.FragParse(pkt[:n])
		if err != nil || h.Sid != sid {
			continue
		}
		raw, ok := d.Feed(h, frag)
		if !ok {
			continue
		}
		dec, err := sc.Open(raw)
		if err != nil {
			continue
		}
		var m protocol.Msg
		if m.Decode(dec) != nil {
			continue
		}
		if m.T == protocol.TBeat {
			return
		}
	}
}

// 유휴 세션 만료
func TestExpireIdle(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	go s.loop()

	_, _, sid := fakeClient(t, s, uc)
	if len(s.machines()) != 1 {
		t.Fatal("want 1 machine")
	}
	// at를 과거로 돌려 만료 유도
	s.mu.Lock()
	s.smap[sid].at = time.Now().Add(-sessionIdleTO - time.Minute)
	s.mu.Unlock()
	if n := s.expireIdle(time.Now()); n != 1 {
		t.Fatalf("want expire 1, got %d", n)
	}
	if len(s.machines()) != 0 {
		t.Fatal("want 0 machines after expire")
	}
}
