package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"

	"rhkwp/protocol"
)

func TestBootstrapAndRelay(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, err := newServer(uc, base)
	if err != nil {
		t.Fatal(err)
	}
	go s.loop()
	c, sc, sid := fakeClient(t, s, uc)
	// 서버 → 클라이언트 req 릴레이
	a, _ := json.Marshal(map[string]any{"cmd": protocol.CmdSysinfo, "args": map[string]any{}})
	if err := s.toClient(sid, &protocol.Msg{T: protocol.TReq, ID: "aa", A: a}); err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := c.ReadFromUDP(pkt)
	if err != nil {
		t.Fatal(err)
	}
	h, frag, err := protocol.FragParse(pkt[:n])
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := protocol.NewDefrag().Feed(h, frag)
	if !ok {
		t.Fatal("incomplete")
	}
	dec, err := sc.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	var gm protocol.Msg
	if err := gm.Decode(dec); err != nil {
		t.Fatal(err)
	}
	if gm.Cmd() != protocol.CmdSysinfo {
		t.Fatalf("cmd %q", gm.Cmd())
	}
}

// fakeClient: reg → skey 부트스트랩까지 수행한 가짜 클라이언트
func fakeClient(t *testing.T, s *server, uc *net.UDPConn) (*net.UDPConn, *protocol.Cipher, uint16) {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, uc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	base, _ := protocol.BaseKey()
	plain, _ := (&protocol.Msg{T: protocol.TReg, Host: "FAKE"}).Encode()
	ct, _ := base.Seal(plain)
	for _, o := range protocol.FragOffsets(len(ct)) {
		h := protocol.TunHdr{Idx: o.Idx, Tot: o.Tot}
		if _, err := c.Write(protocol.FragBuild(txid(), false, h, ct[o.Start:o.Start+o.Len])); err != nil {
			t.Fatal(err)
		}
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	pkt := make([]byte, 4096)
	d := protocol.NewDefrag()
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
		sid64, err := strconv.ParseUint(m.SID, 16, 16)
		if err != nil {
			t.Fatal(err)
		}
		key, err := base64.StdEncoding.DecodeString(m.K)
		if err != nil {
			t.Fatal(err)
		}
		sc, err := protocol.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Time{})
		return c, sc, uint16(sid64)
	}
}
