package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

// newTestServer: 실제 UDP 포트에 http3.Server를 띄운 통합 테스트 서버.
// ListenUDP(127.0.0.1:0) → newServer → newH3Server(s.h3Handler(), cert, s.mask) → go srv.Serve(pc).
func newTestServer(t *testing.T) (*server, net.PacketConn) {
	t.Helper()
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
	srv := newH3Server(s.h3Handler(), cert, s.mask)
	go srv.Serve(uc)
	t.Cleanup(func() { _ = srv.Close(); _ = uc.Close() })
	return s, uc
}

// fakeH3: protocol.Connect로 등록하고 제어 스트림(bidi)까지 연 테스트 클라이언트.
func fakeH3(t *testing.T, s *server, pc net.PacketConn) (*protocol.H3Conn, uint16, *protocol.Cipher, protocol.Bidi) {
	t.Helper()
	base, _ := protocol.BaseKey()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	cfg := protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask}
	c, sid, ciph, err := protocol.Connect(ctx, cfg, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	b, err := c.OpenBidi(ctx, "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return c, sid, ciph, b
}

// dialWS: 테스트용 웹소켓 클라이언트를 연결한다.
func dialWS(t *testing.T, s *server) *websocket.Conn {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(s.handleWS))
	t.Cleanup(ts.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	ws, _, err := websocket.Dial(ctx, strings.Replace(ts.URL, "http://", "ws://", 1)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })
	return ws
}

// readWSOut: klog/frame 등 원하는 타입의 ws 메시지가 올 때까지 읽는다.
func readWSOut(t *testing.T, ws *websocket.Conn, want string) wsOut {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out wsOut
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("wait %s: %v", want, err)
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		if out.T == want {
			return out
		}
	}
}

// 1) 등록 → 세션 등록 + machines 푸시
func TestH3RegisterMachineList(t *testing.T) {
	s, pc := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // 초기 machines(빈 목록)
		t.Fatal(err)
	}
	_, sid, _, _ := fakeH3(t, s, pc)
	out := readWSOut(t, ws, "machines")
	found := false
	for _, m := range out.MS {
		if m["host"] == "FAKE" && m["sid"] == sidHex(sid) {
			found = true
		}
	}
	if !found {
		t.Fatalf("machines %+v 에 host FAKE / sid %s 없음", out.MS, sidHex(sid))
	}
}

// 2) 인증: 토큰 없음/불일치 → 401, 정상 토큰 + cipher-sealed 본문 → 204
func TestH3AuthRequired(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask}

	// (a) 토큰 없이 → 401 (미등록 연결)
	anon, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer anon.Close()
	resp, err := anon.Post(ctx, "/v1/snapshot", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-token: want 401, got %d", resp.StatusCode)
	}

	// (b) 정상 토큰 + cipher-sealed 본문 → 204
	c, sid, ciph, _ := fakeH3(t, s, pc)
	sealed, err := ciph.Seal([]byte{0xff, 0xd8, 0xff, 0xe0})
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c.Post(ctx, "/v1/snapshot", sealed)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("good-token: want 204, got %d", resp.StatusCode)
	}

	// (c) 잘못된 토큰 → 401: 세션 만료로 토큰을 인덱스에서 제거한 뒤 재시도
	s.mu.Lock()
	s.smap[sid].at = time.Now().Add(-sessionIdleTO - time.Minute)
	s.mu.Unlock()
	s.expireIdle(time.Now())
	resp, err = c.Post(ctx, "/v1/snapshot", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale-token: want 401, got %d", resp.StatusCode)
	}
}

// 3) snapshot → ws {t:"frame"} 브로드캐스트
func TestH3SnapshotBroadcast(t *testing.T) {
	s, pc := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // 초기 machines
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, sid, ciph, _ := fakeH3(t, s, pc)
	jpg := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46} // 가짜 JPEG
	sealed, err := ciph.Seal(jpg)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(ctx, "/v1/snapshot", sealed)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("snapshot status %d", resp.StatusCode)
	}
	out := readWSOut(t, ws, "frame")
	if out.SID != sidHex(sid) {
		t.Fatalf("frame sid %q want %q", out.SID, sidHex(sid))
	}
	got, err := base64.StdEncoding.DecodeString(out.J)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, jpg) {
		t.Fatalf("frame bytes %v want %v", got, jpg)
	}
}

// 4) /v1/live 하이재킹 → attachVNC 브리지 왕복
func TestH3LiveBridge(t *testing.T) {
	s, pc := newTestServer(t)
	c, sid, _, _ := fakeH3(t, s, pc)

	ch, ok := s.vncRegister(sid)
	if !ok {
		t.Fatal("register waiter")
	}
	defer s.vncUnregister(sid, ch)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := c.OpenBidi(ctx, "/v1/live")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	// attachVNC가 HTTP/3 스트림을 대기 채널로 넘긴다.
	var st io.ReadWriteCloser
	select {
	case st = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("no vnc stream attached")
	}

	// 브라우저측은 net.Pipe로 흉내낸다.
	browser, browserServer := net.Pipe()
	defer browser.Close()
	defer browserServer.Close()
	go bridge(st, browserServer)

	// 브라우저 → 클라이언트 스트림
	if _, err := browser.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 3)
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("browser->client %v", got)
	}
	// 클라이언트 스트림 → 브라우저
	if _, err := b.Write([]byte{9, 8, 7}); err != nil {
		t.Fatal(err)
	}
	got2 := make([]byte, 3)
	if _, err := io.ReadFull(browser, got2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got2, []byte{9, 8, 7}) {
		t.Fatalf("client->browser %v", got2)
	}
}

// beatAckFramedLen: TBeat를 보내고 서버 ack의 프레임 길이(4바이트 길이 프리픽스)를 읽는다.
// protocol.ReadMsg는 길이 프리픽스를 소비하므로, 여기서는 스트림을 직접 읽어 와이어 크기를 잰다.
func beatAckFramedLen(t *testing.T, b protocol.Bidi, ciph *protocol.Cipher, sid uint16) int {
	t.Helper()
	if err := protocol.WriteMsg(b, ciph, &protocol.Msg{T: protocol.TBeat, SID: sidHex(sid)}, 0); err != nil {
		t.Fatal(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(b, hdr[:]); err != nil {
		t.Fatal(err)
	}
	return int(binary.BigEndian.Uint32(hdr[:]))
}

// 5) 패딩이 실제 와이어에서 관측된다: 같은 TBeat ack의 프레임 길이가 s.mask.PadMin/PadMax에
// 따라 커진다. h3Writer.pad는 제어 스트림 오픈(attachCtl) 시점에 캡처되므로, 마스크 교체 후
// 두 번째 제어 스트림이 새 값을 사용한다 (스펙 §6.3 ContentPaddingAddition).
func TestH3PaddingObservableOnWire(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// (a) 패딩 0
	s.mu.Lock()
	s.mask.PadMin, s.mask.PadMax = 0, 0
	s.mu.Unlock()
	c, sid, ciph, b := fakeH3(t, s, pc)
	n0 := beatAckFramedLen(t, b, ciph, sid)

	// (b) 패딩 512: 마스크 교체 후 두 번째 제어 스트림
	s.mu.Lock()
	s.mask.PadMin, s.mask.PadMax = 512, 512
	s.mu.Unlock()
	b2, err := c.OpenBidi(ctx, "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	n1 := beatAckFramedLen(t, b2, ciph, sid)

	if delta := n1 - n0; delta < 512 {
		t.Fatalf("패딩이 와이어에서 관측되지 않음: pad0=%d pad512=%d delta=%d (want >=512)", n0, n1, delta)
	}
}

// 6) register 응답의 skey가 자기 정합적이어야 한다: sid는 실제 세션으로 해석되고,
// 토큰은 byToken으로 그 세션을 가리키며, 키는 세션 복호화에 쓰인다 (리뷰 Finding 3).
func TestRegisterSkeySelfConsistent(t *testing.T) {
	s, pc := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: s.mask}
	c, err := protocol.DialH3(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	reg, err := (&protocol.Msg{T: protocol.TReg, Host: "HOST"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.base.Seal(reg)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(ctx, "/v1/register", ct)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.base.Open(body)
	if err != nil {
		t.Fatal(err)
	}
	var sk protocol.Msg
	if err := sk.Decode(raw); err != nil {
		t.Fatal(err)
	}

	sid, err := strconv.ParseUint(sk.SID, 16, 16)
	if err != nil {
		t.Fatal(err)
	}
	ss := s.sess(uint16(sid))
	if ss == nil {
		t.Fatalf("skey sid %s resolves to no session", sk.SID)
	}
	if s.byToken(sk.Tok) != ss {
		t.Fatal("skey token must resolve to the session")
	}
	key, err := base64.StdEncoding.DecodeString(sk.K)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, ss.key) {
		t.Fatal("skey key must match the session key")
	}
	ciph, err := protocol.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ciph.Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ss.cipher.Open(sealed); err != nil {
		t.Fatalf("skey key must decrypt with session cipher: %v", err)
	}
}
