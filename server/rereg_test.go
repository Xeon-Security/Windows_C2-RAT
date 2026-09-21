package main

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"rhkwp/protocol"
)

// swappableHandler: 테스트에서 핸들러를 안전하게 교체하기 위한 래퍼.
// http3.Server가 요청마다 Handler를 읽으므로, 직접 필드를 바꾸면 -race에서 걸린다.
type swappableHandler struct {
	mu sync.RWMutex
	h  http.Handler
}

func (s *swappableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	h := s.h
	s.mu.RUnlock()
	h.ServeHTTP(w, r)
}

func (s *swappableHandler) set(h http.Handler) {
	s.mu.Lock()
	s.h = h
	s.mu.Unlock()
}

// 동일 연결 재등록 → sid 재사용, 중복 없음 (skey 유실 재시도 대응)
func TestBootstrapDedup(t *testing.T) {
	s, pc := newTestServer(t)
	c, sid1, _, _ := fakeH3(t, s, pc)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base, _ := protocol.BaseKey()
	sid2, _, err := c.Register(ctx, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	if sid1 != sid2 {
		t.Fatalf("same-conn rereg should reuse sid, got %04x vs %04x", sid1, sid2)
	}
	if got := len(s.machines()); got != 1 {
		t.Fatalf("want 1 machine after rereg, got %d", got)
	}
}

// 다른 연결(다른 소스 포트)이지만 같은 host → 같은 IP(루프백)라 sid 재사용 (포트는 매칭 키에서 제외)
func TestBootstrapReuseAcrossConns(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base, _ := protocol.BaseKey()
	cfg := protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask}
	c1, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	sid1, _, err := c1.Register(ctx, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	sid2, _, err := c2.Register(ctx, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	if sid1 != sid2 {
		t.Fatalf("same host+ip across conns must reuse sid, got %04x vs %04x", sid1, sid2)
	}
	if got := len(s.machines()); got != 1 {
		t.Fatalf("want 1 machine after same-host reconnect, got %d", got)
	}
}

// 다른 host → 별도 sid (충돌 금지)
func TestBootstrapDistinctHosts(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base, _ := protocol.BaseKey()
	cfg := protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask}
	c1, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	sid1, _, err := c1.Register(ctx, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	sid2, _, err := c2.Register(ctx, base, "OTHER")
	if err != nil {
		t.Fatal(err)
	}
	if sid1 == sid2 {
		t.Fatalf("distinct hosts should get distinct sids, both %04x", sid1)
	}
	if got := len(s.machines()); got != 2 {
		t.Fatalf("want 2 machines, got %d", got)
	}
}

// 하트비트 왕복: 클라이언트 hb → 서버 ack (제어 스트림)
func TestHeartbeatAck(t *testing.T) {
	s, pc := newTestServer(t)
	_, sid, ciph, b := fakeH3(t, s, pc)
	if err := protocol.WriteMsg(b, ciph, &protocol.Msg{T: protocol.TBeat, SID: sidHex(sid)}, 0); err != nil {
		t.Fatal(err)
	}
	m, err := protocol.ReadMsg(b, ciph)
	if err != nil {
		t.Fatal(err)
	}
	if m.T != protocol.TBeat || m.SID != sidHex(sid) {
		t.Fatalf("want hb ack, got %+v", m)
	}
}

// 유휴 세션 만료 (스토어 레벨, HTTP/3 트래픽 불필요)
func TestExpireIdle(t *testing.T) {
	base, _ := protocol.BaseKey()
	s, _ := newServer(base)
	ss, _, _, _, err := s.addSess("FAKE", "192.0.2.1:55555")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.machines()) != 1 {
		t.Fatal("want 1 machine")
	}
	// at를 과거로 돌려 만료 유도
	s.mu.Lock()
	ss.at = time.Now().Add(-sessionIdleTO - time.Minute)
	s.mu.Unlock()
	if n := s.expireIdle(time.Now()); n != 1 {
		t.Fatalf("want expire 1, got %d", n)
	}
	if len(s.machines()) != 0 {
		t.Fatal("want 0 machines after expire")
	}
	if s.byToken(ss.tok) != nil {
		t.Fatal("expired token must be gone")
	}
}

// 서버가 늦게 떠도 payload가 재시도로 결국 등록된다.
func TestRegisterRetryUntilServerReady(t *testing.T) {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := protocol.BaseKey()
	s, err := newServer(base)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := selfSignedCert("test.local")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	sh := &swappableHandler{h: mux}
	srv := newH3Server(sh, cert, s.mask)
	go srv.Serve(uc)
	t.Cleanup(func() { _ = srv.Close(); _ = uc.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := protocol.H3Config{Addr: uc.LocalAddr().String(), Front: "test.local", Mask: s.mask}
	sidCh := make(chan uint16, 1)
	go func() {
		c, sid, _, err := protocol.Connect(ctx, cfg, base, "FAKE")
		if err == nil {
			sidCh <- sid
		}
		if c != nil {
			_ = c.Close()
		}
	}()

	// 200ms 후 실제 핸들러로 교체
	time.Sleep(200 * time.Millisecond)
	sh.set(s.h3Handler())

	select {
	case sid := <-sidCh:
		if s.sess(sid) == nil {
			t.Fatal("session not found after register")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("register did not succeed within 5s")
	}
}
