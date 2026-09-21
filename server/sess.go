package main

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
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
	addr   net.Addr
	defrag *protocol.Defrag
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

// send: 메시지를 프레이밍해 스트림에 쓴다. 닫힌 뒤에는 오류를 반환한다(패닉 없음).
func (h *h3Writer) send(m *protocol.Msg) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.alive {
		return fmt.Errorf("control stream closed")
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
	uc      *net.UDPConn
	base    *protocol.Cipher
	next    uint16
	smap    map[uint16]*sess
	tokmap  map[string]uint16 // 토큰 → sid (ram 전용, 세션 만료 시 함께 정리)
	mask    protocol.Mask
	sdefrag *protocol.Defrag
	ws      []*wsNode
	vmu     sync.Mutex
	vncWait map[uint16]chan io.ReadWriteCloser
}

func newServer(uc *net.UDPConn, base *protocol.Cipher) (*server, error) {
	return &server{
		uc:      uc,
		base:    base,
		next:    1,
		smap:    map[uint16]*sess{},
		tokmap:  map[string]uint16{},
		mask:    protocol.DefaultMask(),
		sdefrag: protocol.NewDefrag(),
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
// 재등록 경로(addSess·bootstrap)가 공유 — 재등록 전 발급된 토큰을 즉시 폐기한다.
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

// addSess: 호스트·원격 주소 기준으로 세션을 생성하거나 재사용한다.
// 재사용 시 sid를 유지하되 세션키·토큰은 새로 발급한다 (스펙 §6.2).
func (s *server) addSess(host, remote string) (*sess, error) {
	key := make([]byte, 32)
	if _, err := crand.Read(key); err != nil {
		return nil, err
	}
	ciph, err := protocol.NewCipher(key)
	if err != nil {
		return nil, err
	}
	tok, err := newToken()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range s.smap {
		if ss.host == host && ss.remote == remote {
			s.clearTokenLocked(ss) // 낡은 토큰 인덱스 정리
			ss.key = key
			ss.cipher = ciph
			ss.tok = tok
			ss.at = time.Now()
			s.tokmap[tok] = ss.sid
			return ss, nil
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
	return ss, nil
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
func (s *server) detachCtl(ss *sess, w *h3Writer) {
	s.mu.Lock()
	if ss.ctl == w {
		w.close() // send가 dead 스트림에 쓰지 않도록 alive=false (h3Writer.mu 보호)
		ss.ctl = nil
	}
	s.mu.Unlock()
}

// touch: 세션 활동 시각을 갱신한다.
func (s *server) touch(ss *sess) {
	s.mu.Lock()
	ss.at = time.Now()
	s.mu.Unlock()
}

func txid() uint16 { return uint16(mrand.Int()) }

func sidHex(sid uint16) string { return fmt.Sprintf("%04x", sid) }

func (s *server) sess(sid uint16) *sess {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.smap[sid]
}

func (s *server) loop() error {
	pkt := make([]byte, 4096)
	for {
		n, addr, err := s.uc.ReadFromUDP(pkt)
		if err != nil {
			return err
		}
		h, frag, err := protocol.FragParse(pkt[:n])
		if err != nil {
			continue // 우리 터널이 아닌 일반 DNS
		}
		if h.Sid == 0 {
			if err := s.bootstrap(addr, h, frag); err != nil {
				log.Printf("bootstrap: %v", err)
			}
			continue
		}
		ss := s.sess(h.Sid)
		if ss == nil {
			continue
		}
		raw, ok := ss.defrag.Feed(h, frag)
		if !ok {
			continue
		}
		s.mu.Lock()
		ss.at = time.Now()
		ss.addr = addr
		s.mu.Unlock()
		dec, err := ss.cipher.Open(raw)
		if err != nil {
			continue
		}
		m := &protocol.Msg{}
		if err := m.Decode(dec); err != nil {
			continue
		}
		switch m.T {
		case protocol.TRes:
			s.broadcast(m)
		case protocol.TEvt:
			s.pushEvt(m)
		case protocol.TBeat:
			_ = s.toClient(ss.sid, &protocol.Msg{T: protocol.TBeat, SID: m.SID})
		}
	}
}

func (s *server) bootstrap(addr *net.UDPAddr, h protocol.TunHdr, frag []byte) error {
	raw, ok := s.sdefrag.Feed(h, frag)
	if !ok {
		return nil
	}
	dec, err := s.base.Open(raw)
	if err != nil {
		return fmt.Errorf("base open: %w", err)
	}
	m := &protocol.Msg{}
	if err := m.Decode(dec); err != nil {
		return err
	}
	if m.T != protocol.TReg {
		return fmt.Errorf("want reg, got %q", m.T)
	}
	key := make([]byte, 32)
	if _, err := crand.Read(key); err != nil {
		return err
	}
	ciph, err := protocol.NewCipher(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	var sid uint16
	reused := false
	for _, ss := range s.smap {
		if ss.host == m.Host && ss.addr.String() == addr.String() {
			sid = ss.sid
			s.clearTokenLocked(ss) // H3로 발급된 토큰을 DNS 재등록 시 폐기
			ss.key = key
			ss.cipher = ciph
			ss.addr = addr
			ss.at = time.Now()
			ss.defrag = protocol.NewDefrag()
			reused = true
			break
		}
	}
	if !reused {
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
		s.smap[sid] = &sess{sid: sid, key: key, cipher: ciph, host: m.Host, addr: addr, defrag: protocol.NewDefrag(), at: time.Now()}
	}
	s.mu.Unlock()
	if reused {
		log.Printf("re-register %q (%s)", m.Host, sidHex(sid))
	} else {
		log.Printf("new machine %q (%s)", m.Host, sidHex(sid))
	}
	s.pushMachines()
	sk := &protocol.Msg{T: protocol.TSKey, SID: sidHex(sid), K: base64.StdEncoding.EncodeToString(key)}
	plain, err := sk.Encode()
	if err != nil {
		return err
	}
	ct, err := s.base.Seal(plain)
	if err != nil {
		return err
	}
	for _, o := range protocol.FragOffsets(len(ct)) {
		hh := protocol.TunHdr{Idx: o.Idx, Tot: o.Tot}
		if _, err := s.uc.WriteToUDP(protocol.FragBuild(txid(), true, hh, ct[o.Start:o.Start+o.Len]), addr); err != nil {
			return err
		}
	}
	return nil
}

// toClient: 제어 스트림이 있으면 스트림으로, 없으면 기존 UDP 경로로 보낸다 (Task 9에서 UDP 폴백 제거).
func (s *server) toClient(sid uint16, m *protocol.Msg) error {
	s.mu.Lock()
	ss := s.smap[sid]
	var ctl *h3Writer
	var ciph *protocol.Cipher
	var addr *net.UDPAddr
	if ss != nil {
		ctl = ss.ctl
		ciph = ss.cipher
		addr, _ = ss.addr.(*net.UDPAddr)
	}
	s.mu.Unlock()
	if ss == nil {
		return fmt.Errorf("no session %s", sidHex(sid))
	}
	if ctl != nil {
		return ctl.send(m)
	}
	if addr == nil {
		return fmt.Errorf("no session %s", sidHex(sid))
	}
	plain, err := m.Encode()
	if err != nil {
		return err
	}
	ct, err := ciph.Seal(plain)
	if err != nil {
		return err
	}
	for _, o := range protocol.FragOffsets(len(ct)) {
		hh := protocol.TunHdr{Sid: sid, Idx: o.Idx, Tot: o.Tot}
		if _, err := s.uc.WriteToUDP(protocol.FragBuild(txid(), true, hh, ct[o.Start:o.Start+o.Len]), addr); err != nil {
			return err
		}
	}
	return nil
}

func addrIP(a net.Addr) string {
	if ua, ok := a.(*net.UDPAddr); ok {
		return ua.IP.String()
	}
	return ""
}

func (s *server) machines() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]string{}
	for _, ss := range s.smap {
		out = append(out, map[string]string{"sid": sidHex(ss.sid), "host": ss.host, "ip": addrIP(ss.addr)})
	}
	return out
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
