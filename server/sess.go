package main

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

type sess struct {
	sid    uint16
	key    []byte
	cipher *protocol.Cipher
	host   string
	remote string    // 스펙 §8.4: 원격 주소 문자열 (HTTP/3 경로 기준)
	tok    string    // Bearer 토큰 (ram 전용, byToken 인덱스로 조회)
	ctl    *h3Writer // 제어 스트림 (미접속이면 nil)
	at     time.Time
}

// h3Writer: 제어 스트림에 프레이밍 메시지를 직렬화해 쓴다.
// 스트림의 Write는 동시 호출이 불가하므로 뮤텍스로 직렬화한다 (스펙 §8.4).
type h3Writer struct {
	mu    sync.Mutex
	w     io.Writer
	ciph  *protocol.Cipher
	pad   func() int
	alive bool
}

// h3WriteTO: 정체된 HTTP/3 스트림 쓰기가 h3Writer.mu를 무한 점유하지 않게 하는 쓰기 데드라인.
// wsNode.send의 wsWriteTO(5s)와 같은 패턴이다.
const h3WriteTO = 5 * time.Second

// send: 메시지를 프레이밍해 스트림에 쓴다. 닫힌 뒤에는 오류를 반환한다(패닉 없음).
// 쓰기 데드라인을 걸어 정체된 스트림이 뮤텍스를 오래 잡지 않게 한다 (스펙 §8.4).
func (h *h3Writer) send(m *protocol.Msg) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.alive {
		return fmt.Errorf("control stream closed")
	}
	if dw, ok := h.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = dw.SetWriteDeadline(time.Now().Add(h3WriteTO))
		defer dw.SetWriteDeadline(time.Time{}) // 쓰기 후 데드라인 해제
	}
	return protocol.WriteMsg(h.w, h.ciph, m, h.pad())
}

// close: 스트림을 dead로 표시한다. send가 alive를 h.mu 아래에서 읽으므로 여기서도 같은 뮤텍스로 보호한다.
func (h *h3Writer) close() {
	h.mu.Lock()
	h.alive = false
	h.mu.Unlock()
}

type server struct {
	mu      sync.Mutex
	base    *protocol.Cipher
	next    uint16
	smap    map[uint16]*sess
	tokmap  map[string]uint16 // 토큰 → sid (ram 전용, 세션 만료 시 함께 정리)
	mask    protocol.Mask
	ws      []*wsNode
	vmu     sync.Mutex
	vncWait map[uint16]chan io.ReadWriteCloser
}

func newServer(base *protocol.Cipher) (*server, error) {
	return &server{
		base:   base,
		next:   1,
		smap:   map[uint16]*sess{},
		tokmap: map[string]uint16{},
		mask:   protocol.DefaultMask(),
	}, nil
}

// newToken: 32바이트 랜덤 토큰을 base64url로 인코딩 (ram 전용).
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := crand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// clearTokenLocked: 토큰 인덱스에서 세션의 현재 토큰을 제거하고 ss.tok을 비운다 (s.mu 선점 필수).
// 재등록 경로(addSess)가 사용 — 재등록 전 발급된 토큰을 즉시 폐기한다.
func (s *server) clearTokenLocked(ss *sess) {
	if ss.tok != "" {
		delete(s.tokmap, ss.tok)
		ss.tok = ""
	}
}

// byToken: 토큰 → 세션. 없으면 nil (스펙 §8.4 인증 경로).
func (s *server) byToken(tok string) *sess {
	s.mu.Lock()
	defer s.mu.Unlock()
	sid, ok := s.tokmap[tok]
	if !ok {
		return nil
	}
	return s.smap[sid]
}

// addSess: 호스트·원격 IP 기준으로 세션을 생성하거나 재사용한다.
// 재사용 시 sid를 유지하되 세션키·토큰은 새로 발급한다 (스펙 §6.2).
// 매칭 키는 host + 원격 IP(포트 제거)다 — HTTP/3는 재연결마다 소스 포트가 바뀌므로
// 포트를 포함하면 재연결이 항상 새 sid를 발급해 고스트 머신이 생긴다.
// 발급한 sid·key·tok을 반환값으로 돌려준다: 호출자가 s.mu를 다시 잡고 *sess에서
// 읽으면, 그 사이 동시 재등록이 key/tok을 교체해 다른 클라이언트의 자격을 섞을 수 있다.
func (s *server) addSess(host, remote string) (*sess, uint16, []byte, string, error) {
	key := make([]byte, 32)
	if _, err := crand.Read(key); err != nil {
		return nil, 0, nil, "", err
	}
	ciph, err := protocol.NewCipher(key)
	if err != nil {
		return nil, 0, nil, "", err
	}
	tok, err := newToken()
	if err != nil {
		return nil, 0, nil, "", err
	}
	ip := ipFromRemote(remote) // 매칭 키: 포트 제거
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range s.smap {
		if ss.host == host && ipFromRemote(ss.remote) == ip {
			s.clearTokenLocked(ss) // 낡은 토큰 인덱스 정리
			ss.key = key
			ss.cipher = ciph
			ss.tok = tok
			ss.at = time.Now()
			s.tokmap[tok] = ss.sid
			return ss, ss.sid, key, tok, nil
		}
	}
	var sid uint16
	for {
		sid = s.next
		s.next++
		if s.next == 0 {
			s.next = 1 // 0은 부트스트랩 예약
		}
		if sid != 0 {
			break
		}
	}
	ss := &sess{sid: sid, key: key, cipher: ciph, host: host, remote: remote, tok: tok, at: time.Now()}
	s.smap[sid] = ss
	s.tokmap[tok] = sid
	return ss, sid, key, tok, nil
}

// attachCtl: 제어 스트림을 세션에 연결하고 at를 갱신한다 (스펙 §8.3).
func (s *server) attachCtl(ss *sess, w *h3Writer) {
	s.mu.Lock()
	ss.ctl = w
	ss.at = time.Now()
	s.mu.Unlock()
}

// detachCtl: 자신의 스트림일 때만 ctl을 비우고 writer를 dead로 표시한다.
// (늦게 끝나는 이전 스트림 정리가 새 스트림 등록을 지우는 것을 막는다 — vncUnregister와 동일 패턴)
// w.close()는 s.mu 밖에서 호출한다: send가 h3Writer.mu를 잡고 정체된 스트림에 쓰고 있어도
// 서버 전체(s.mu)가 멈추지 않게 한다.
func (s *server) detachCtl(ss *sess, w *h3Writer) {
	s.mu.Lock()
	cur := ss.ctl
	if cur == w {
		ss.ctl = nil
	}
	s.mu.Unlock()
	if cur == w {
		w.close() // send가 dead 스트림에 쓰지 않도록 alive=false (h3Writer.mu 보호)
	}
}

// touch: 세션 활동 시각을 갱신한다.
func (s *server) touch(ss *sess) {
	s.mu.Lock()
	ss.at = time.Now()
	s.mu.Unlock()
}

func sidHex(sid uint16) string { return fmt.Sprintf("%04x", sid) }

func (s *server) sess(sid uint16) *sess {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.smap[sid]
}

// toClient: 제어 스트림(h3Writer)으로 메시지를 보낸다. 스트림 전용(HTTP/3) — 제어 스트림이 없으면 오류.
func (s *server) toClient(sid uint16, m *protocol.Msg) error {
	s.mu.Lock()
	ss := s.smap[sid]
	var ctl *h3Writer
	if ss != nil {
		ctl = ss.ctl
	}
	s.mu.Unlock()
	if ss == nil || ctl == nil {
		return fmt.Errorf("no session %s", sidHex(sid))
	}
	return ctl.send(m)
}

func (s *server) machines() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]string{}
	for _, ss := range s.smap {
		out = append(out, map[string]string{"sid": sidHex(ss.sid), "host": ss.host, "ip": ipFromRemote(ss.remote)})
	}
	return out
}

// ipFromRemote: "host:port" 원격 주소 문자열에서 IP 부분을 추출한다 (스펙 §8.4 기준).
func ipFromRemote(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}

// sessionIdleTO: 하트비트(25s) 3회 유실 + 여유. 초과 시 고스트 세션 정리.
const sessionIdleTO = 120 * time.Second

func (s *server) expireIdle(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for sid, ss := range s.smap {
		if now.Sub(ss.at) > sessionIdleTO {
			delete(s.smap, sid)
			delete(s.tokmap, ss.tok)
			n++
		}
	}
	return n
}

func (s *server) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		if n := s.expireIdle(time.Now()); n > 0 {
			log.Printf("expired %d session(s)", n)
			s.pushMachines()
		}
	}
}

// --- 웹소켓 브로드캐스트 ---

type wsOut struct {
	T   string              `json:"t"`
	SID string              `json:"sid,omitempty"`
	ID  string              `json:"id,omitempty"`
	OK  *bool               `json:"ok,omitempty"`
	J   string              `json:"j,omitempty"`
	D   json.RawMessage     `json:"d,omitempty"`
	MS  []map[string]string `json:"ms,omitempty"`
}

type wsNode struct{ c *websocket.Conn }

var wsWriteTO = 5 * time.Second // 느린 ws 클라이언트가 UDP 수신 루프를 무한 대기시키지 않도록

func (w *wsNode) send(o *wsOut) {
	b, err := json.Marshal(o)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), wsWriteTO)
	defer cancel()
	if err := w.c.Write(ctx, websocket.MessageText, b); err != nil {
		_ = w.c.CloseNow() // 리더 고루틴이 delWS로 정리
	}
}

func (s *server) addWS(w *wsNode) {
	s.mu.Lock()
	s.ws = append(s.ws, w)
	s.mu.Unlock()
}

func (s *server) delWS(w *wsNode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.ws {
		if x == w {
			s.ws = append(s.ws[:i], s.ws[i+1:]...)
			break
		}
	}
}

func (s *server) wsl() []*wsNode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*wsNode(nil), s.ws...)
}

func (s *server) pushMachines() {
	for _, w := range s.wsl() {
		w.send(&wsOut{T: "machines", MS: s.machines()})
	}
}

func (s *server) broadcast(m *protocol.Msg) {
	for _, w := range s.wsl() {
		w.send(&wsOut{T: "res", SID: m.SID, ID: m.ID, OK: m.OK, D: m.D})
	}
}

func (s *server) pushEvt(m *protocol.Msg) {
	for _, w := range s.wsl() {
		w.send(&wsOut{T: "klog", SID: m.SID, D: m.A}) // evt의 A(이벤트 배치)를 UI d로 전달
	}
}
