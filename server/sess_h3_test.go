package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"rhkwp/protocol"
)

func TestByTokenRoundTrip(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)

	ss, _, _, _, err := s.addSess("HOST-A", "192.0.2.1:55555")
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
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)

	ss1, _, _, _, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	tok1 := ss1.tok
	key1 := append([]byte(nil), ss1.key...)

	// 같은 host + 같은 IP, 다른 소스 포트 → 재사용 (포트는 매칭 키에서 제외)
	ss2, _, _, _, err := s.addSess("HOST", "192.0.2.1:60000")
	if err != nil {
		t.Fatal(err)
	}
	if ss2.sid != ss1.sid {
		t.Fatalf("same host+ip (different port) must reuse sid: %04x vs %04x", ss1.sid, ss2.sid)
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

	// 다른 host → 새 sid
	ss3, _, _, _, err := s.addSess("OTHER", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if ss3.sid == ss1.sid {
		t.Fatal("different host must allocate a new sid")
	}

	// 같은 host + 다른 IP → 새 sid (복제 VM/다른 머신)
	ss4, _, _, _, err := s.addSess("HOST", "192.0.2.9:55555")
	if err != nil {
		t.Fatal(err)
	}
	if ss4.sid == ss1.sid {
		t.Fatal("different ip must allocate a new sid")
	}
}

// TestAddSessReturnsIssuedCreds: addSess가 발급한 sid·key·tok이 반환값으로 자기 정합하게 돌아온다.
// 호출자가 *sess에서 다시 읽으면 동시 재등록이 교체한 다른 클라이언트 자격이 섞일 수 있다 (리뷰 Finding 3).
func TestAddSessReturnsIssuedCreds(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)

	ss, sid, key, tok, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if ss.sid != sid {
		t.Fatalf("returned sid %04x != ss.sid %04x", sid, ss.sid)
	}
	if !bytes.Equal(key, ss.key) {
		t.Fatal("returned key != ss.key")
	}
	if tok != ss.tok {
		t.Fatal("returned tok != ss.tok")
	}
	// 반환 토큰이 세션으로 해석되고, 반환 키가 실제 세션 복호화에 쓰인다.
	if s.byToken(tok) != ss {
		t.Fatal("returned token must resolve to the session")
	}
	ciph, err := protocol.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ciph.Seal([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ss.cipher.Open(sealed); err != nil {
		t.Fatalf("returned key must decrypt with session cipher: %v", err)
	}
}

func TestAttachDetachCtl(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)
	ss, _, _, _, err := s.addSess("HOST", "192.0.2.1:55555")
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

// TestReregisterRevokesToken over HTTP/3: 같은 연결에서 Register를 다시 호출하면 서버가
// addSess 재사용 분기(같은 host+같은 remote)를 타도록 하고, 첫 토큰은 폐기되어 byToken에서
// 사라지고 두 번째 토큰만 유효해야 하며 tokmap에 낡은 항목이 남지 않아야 한다.
func TestReregisterRevokesToken(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base, _ := protocol.BaseKey()

	// protocol.Connect가 한 번 등록(register)을 수행한다.
	c, sid, _, err := protocol.Connect(ctx, protocol.H3Config{
		Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask,
	}, base, "HOST")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ss := s.sess(sid)
	if ss == nil {
		t.Fatal("session not registered")
	}
	s.mu.Lock()
	tok := ss.tok
	s.mu.Unlock()
	if tok == "" {
		t.Fatal("first register must issue a token")
	}

	// 같은 연결에서 두 번째 Register — 같은 원격 주소·호스트이므로 addSess 재사용 분기.
	sid2, _, err := c.Register(ctx, base, "HOST")
	if err != nil {
		t.Fatal(err)
	}
	if sid2 != sid {
		t.Fatalf("same-conn rereg must reuse sid, got %04x vs %04x", sid2, sid)
	}

	// 첫 토큰은 폐기되어야 한다.
	if s.byToken(tok) != nil {
		t.Fatal("reregister must revoke the old token")
	}
	s.mu.Lock()
	_, stale := s.tokmap[tok]
	second := ss.tok
	s.mu.Unlock()
	if stale {
		t.Fatal("tokmap must hold no stale entry after reregister")
	}
	if second == "" || second == tok {
		t.Fatalf("reregister must issue a fresh token, got %q", second)
	}
	if s.byToken(second) != ss {
		t.Fatal("new token must resolve to the session")
	}
}

func TestDetachCtlMarksWriterDead(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)
	ss, _, _, _, err := s.addSess("HOST", "192.0.2.1:55555")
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

// TestToClientNoControlStream: 제어 스트림이 없으면(미접속) toClient가 오류를 반환한다.
// DNS 폴백 경로를 제거했으므로 스트림 전용 동작을 검증한다.
func TestToClientNoControlStream(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)
	ss, _, _, _, err := s.addSess("HOST", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.toClient(ss.sid, &protocol.Msg{T: protocol.TBeat}); err == nil {
		t.Fatal("toClient with no control stream must error")
	}
}
