package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"rhkwp/protocol"
)

func TestByTokenRoundTrip(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)

	ss, err := s.addSess("HOST-A", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.byToken(ss.tok); got != ss {
		t.Fatalf("byToken(%q) = %v, want self", ss.tok, got)
	}
	if s.byToken("no-such-token") != nil {
		t.Fatal("unknown token must resolve to nil")
	}

	// 만료되면 토큰 인덱스에서도 함께 제거되어야 한다.
	s.mu.Lock()
	ss.at = time.Now().Add(-sessionIdleTO - time.Minute)
	s.mu.Unlock()
	if n := s.expireIdle(time.Now()); n != 1 {
		t.Fatalf("expireIdle = %d, want 1", n)
	}
	if s.byToken(ss.tok) != nil {
		t.Fatal("expired token must be gone")
	}
}

func TestAddSessReuse(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)

	ss1, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	tok1 := ss1.tok
	key1 := append([]byte(nil), ss1.key...)
	ss2, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if ss2.sid != ss1.sid {
		t.Fatalf("same host+remote must reuse sid: %04x vs %04x", ss1.sid, ss2.sid)
	}
	if ss2.tok == tok1 {
		t.Fatal("re-register must issue a fresh token")
	}
	if bytes.Equal(ss2.key, key1) {
		t.Fatal("re-register must issue a fresh session key")
	}
	// 토큰 인덱스에 낡은 항목이 없어야 한다.
	if s.byToken(tok1) != nil {
		t.Fatal("stale token must be removed from index")
	}
	if s.byToken(ss2.tok) != ss2 {
		t.Fatal("new token must resolve to the session")
	}

	ss3, err := s.addSess("OTHER", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if ss3.sid == ss1.sid {
		t.Fatal("different host must allocate a new sid")
	}
}

func TestAttachDetachCtl(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	ss, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	w := &h3Writer{w: &buf, ciph: ss.cipher, pad: func() int { return 0 }, alive: true}
	s.attachCtl(ss, w)

	// 제어 스트림으로 프레이밍 메시지가 온전히 도착해야 한다.
	if err := s.toClient(ss.sid, &protocol.Msg{T: protocol.TReq, ID: "q1"}); err != nil {
		t.Fatal(err)
	}
	got, err := protocol.ReadMsg(&buf, ss.cipher)
	if err != nil {
		t.Fatal(err)
	}
	if got.T != protocol.TReq || got.ID != "q1" {
		t.Fatalf("stream msg = %+v", got)
	}

	// detach는 현재 스트림을 비운다.
	s.detachCtl(ss, w)
	if ss.ctl != nil {
		t.Fatal("detach must clear ctl")
	}

	// 낡은 writer로 detach하면 현재 등록을 지워선 안 된다.
	s.attachCtl(ss, w)
	stale := &h3Writer{w: &bytes.Buffer{}, ciph: ss.cipher, pad: func() int { return 0 }, alive: true}
	s.detachCtl(ss, stale)
	if ss.ctl != w {
		t.Fatal("stale detach must not clear the current ctl")
	}
}

func TestH3WriterSendAfterClose(t *testing.T) {
	base, _ := protocol.BaseKey()
	var buf bytes.Buffer
	w := &h3Writer{w: &buf, ciph: base, pad: func() int { return 0 }, alive: false}
	if err := w.send(&protocol.Msg{T: protocol.TBeat}); err == nil {
		t.Fatal("send on closed writer must return error")
	}
	if buf.Len() != 0 {
		t.Fatalf("closed writer must write nothing, wrote %d bytes", buf.Len())
	}
}

func TestBootstrapReregisterRevokesToken(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)

	ss, err := s.addSess("HOST", "203.0.113.7:5353")
	if err != nil {
		t.Fatal(err)
	}
	tok := ss.tok
	// DNS 경로로 재등록되려면 addr이 매칭돼야 한다 (H3 세션은 addr이 nil이므로 주입).
	udpAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 5353}
	s.mu.Lock()
	ss.addr = udpAddr
	s.mu.Unlock()

	plain, _ := (&protocol.Msg{T: protocol.TReg, Host: "HOST"}).Encode()
	ct, _ := base.Seal(plain)
	if err := s.bootstrap(udpAddr, protocol.TunHdr{Tot: 1}, ct); err != nil {
		t.Fatal(err)
	}

	// 재등록으로 기존 토큰이 폐기되어야 한다.
	if s.byToken(tok) != nil {
		t.Fatal("dns re-register must revoke the old token")
	}
	s.mu.Lock()
	_, stale := s.tokmap[tok]
	s.mu.Unlock()
	if stale {
		t.Fatal("tokmap must hold no stale entry after re-register")
	}
	if ss.tok != "" {
		t.Fatalf("ss.tok must be cleared, got %q", ss.tok)
	}
}

func TestDetachCtlMarksWriterDead(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	ss, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	w := &h3Writer{w: &buf, ciph: ss.cipher, pad: func() int { return 0 }, alive: true}
	s.attachCtl(ss, w)
	s.detachCtl(ss, w)
	if ss.ctl != nil {
		t.Fatal("detach must clear ctl")
	}
	if err := w.send(&protocol.Msg{T: protocol.TBeat}); err == nil {
		t.Fatal("send through detached writer must error")
	}
	if buf.Len() != 0 {
		t.Fatalf("detached writer wrote %d bytes", buf.Len())
	}
}

func TestToClientUDPFallback(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	ss, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	// 제어 스트림이 없는 DNS 경로: addr만 있으면 오류 없이 UDP로 보낸다.
	s.mu.Lock()
	ss.addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	s.mu.Unlock()
	if err := s.toClient(ss.sid, &protocol.Msg{T: protocol.TBeat}); err != nil {
		t.Fatalf("udp fallback: %v", err)
	}
}
