package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

// vncRegister: sid별 대기 채널 등록. 이미 대기자가 있으면 false.
func (s *server) vncRegister(sid uint16) (chan *quic.Stream, bool) {
	s.vmu.Lock()
	defer s.vmu.Unlock()
	if s.vncWait == nil {
		s.vncWait = map[uint16]chan *quic.Stream{}
	}
	if _, ok := s.vncWait[sid]; ok {
		return nil, false
	}
	ch := make(chan *quic.Stream, 1)
	s.vncWait[sid] = ch
	return ch, true
}

func (s *server) vncUnregister(sid uint16) {
	s.vmu.Lock()
	delete(s.vncWait, sid)
	s.vmu.Unlock()
}

// attachVNC: 페이로드가 연 kind=1 스트림을 대기 중인 웹소켓에 넘긴다.
// 대기자가 없거나 이미 배정됐으면 false (호출측이 스트림을 닫는다).
func (s *server) attachVNC(sid uint16, st *quic.Stream) bool {
	s.vmu.Lock()
	defer s.vmu.Unlock()
	ch := s.vncWait[sid]
	if ch == nil {
		return false
	}
	select {
	case ch <- st:
		return true
	default:
		return false
	}
}

// bridge: 양방향 복사. 한 쪽이 끝나면 양쪽을 닫아 반대쪽도 깨운다.
func bridge(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst, src io.ReadWriteCloser) {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
		_ = src.Close()
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// handleVNCWS: 브라우저 noVNC WebSocket ↔ 페이로드 RFB QUIC 스트림
func (s *server) handleVNCWS(w http.ResponseWriter, r *http.Request) {
	sid64, err := strconv.ParseUint(r.URL.Query().Get("sid"), 16, 16)
	if err != nil || s.sess(uint16(sid64)) == nil {
		http.Error(w, "no session", http.StatusNotFound)
		return
	}
	sid := uint16(sid64)
	ch, ok := s.vncRegister(sid)
	if !ok {
		http.Error(w, "vnc already open", http.StatusConflict)
		return
	}
	defer s.vncUnregister(sid)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	a, _ := json.Marshal(map[string]any{"cmd": protocol.CmdVNC, "args": map[string]any{}})
	if err := s.toClient(sid, &protocol.Msg{T: protocol.TReq, ID: "vnc", A: a}); err != nil {
		_ = conn.Close(websocket.StatusInternalError, "vnc dial failed")
		return
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var st *quic.Stream
	select {
	case st = <-ch:
	case <-waitCtx.Done():
	}
	if st == nil {
		// 타임아웃 직후 도착한 스트림을 회수해 닫는다(고아 스트림 방지).
		s.vncUnregister(sid)
		select {
		case st = <-ch:
			_ = st.Close()
		default:
		}
		_ = conn.Close(websocket.StatusInternalError, "vnc timeout")
		return
	}
	nc := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	bridge(nc, st)
}
