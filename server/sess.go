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
	addr   net.Addr
	defrag *protocol.Defrag
	at     time.Time
}

type server struct {
	mu      sync.Mutex
	uc      *net.UDPConn
	base    *protocol.Cipher
	next    uint16
	smap    map[uint16]*sess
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
		sdefrag: protocol.NewDefrag(),
	}, nil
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

func (s *server) toClient(sid uint16, m *protocol.Msg) error {
	s.mu.Lock()
	ss := s.smap[sid]
	var ciph *protocol.Cipher
	var addr *net.UDPAddr
	if ss != nil {
		ciph = ss.cipher
		addr, _ = ss.addr.(*net.UDPAddr)
	}
	s.mu.Unlock()
	if ss == nil || addr == nil {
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
