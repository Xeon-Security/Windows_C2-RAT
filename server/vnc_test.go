package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

func TestStreamKind(t *testing.T) {
	var b [3]byte
	binary.BigEndian.PutUint16(b[0:], 7)
	b[2] = 1
	sid, kind, err := streamKind(bytes.NewReader(b[:]))
	if err != nil || sid != 7 || kind != 1 {
		t.Fatalf("kind=%d sid=%d err=%v", kind, sid, err)
	}
	if _, _, err := streamKind(bytes.NewReader([]byte{1})); err == nil {
		t.Fatal("want short err")
	}
}

func TestVNCWaiterExclusive(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	if _, ok := s.vncRegister(3); !ok {
		t.Fatal("first register")
	}
	if _, ok := s.vncRegister(3); ok {
		t.Fatal("second register must fail")
	}
	s.vncUnregister(3)
	if _, ok := s.vncRegister(3); !ok {
		t.Fatal("re-register after unregister")
	}
}

func TestBridgeEcho(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	go bridge(a1, b1)
	go func() {
		buf := make([]byte, 4)
		io.ReadFull(b2, buf)
		b2.Write(buf)
	}()
	if _, err := a2.Write([]byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	a2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(a2, got); err != nil {
		t.Fatal(err)
	}
	if got[3] != 4 {
		t.Fatal("echo mismatch")
	}
}

func TestHandleVNCLifecycle(t *testing.T) {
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
	_, _, sid := fakeClient(t, s, uc)
	ts := httptest.NewServer(http.HandlerFunc(s.handleVNCWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/?sid=" + sidHex(sid)

	// 이전 서브테스트의 대기자가 정리될 때까지 재시도하는 Dial.
	dial := func(t *testing.T) *websocket.Conn {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			ws, _, err := websocket.Dial(ctx, wsURL, nil)
			cancel()
			if err == nil {
				return ws
			}
			if time.Now().After(deadline) {
				t.Fatalf("dial: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// 1) 정상 브리지: 파이프를 payload RFB 스트림으로 attach
	t.Run("bridge", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws := dial(t)
		defer ws.Close(websocket.StatusNormalClosure, "")
		ps, pc := net.Pipe() // ps=payload측(attach), pc=테스트측
		go func() {
			for i := 0; i < 200; i++ {
				if s.attachVNC(sid, ps) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		if err := ws.Write(ctx, websocket.MessageBinary, []byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 3)
		if _, err := io.ReadFull(pc, got); err != nil {
			t.Fatal(err)
		}
		if got[0] != 1 || got[2] != 3 {
			t.Fatalf("ws->pipe %v", got)
		}
		if _, err := pc.Write([]byte{9, 8, 7}); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := ws.Read(ctx); err != nil || len(msg) != 3 || msg[0] != 9 {
			t.Fatalf("pipe->ws msg=%v err=%v", msg, err)
		}
	})

	// 2) 타임아웃: vncWaitTO 안에 스트림이 없으면 WS가 닫혀야 함.
	//    busy가 8초 대기자를 남기므로 그 전에 실행한다.
	t.Run("timeout", func(t *testing.T) {
		old := vncWaitTO
		vncWaitTO = 50 * time.Millisecond
		defer func() { vncWaitTO = old }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws := dial(t)
		defer ws.Close(websocket.StatusNormalClosure, "")
		if _, _, err := ws.Read(ctx); err == nil {
			t.Fatal("want close on stream timeout")
		}
	})

	// 3) 동시 접속 거절(409): 첫 WS가 대기 중일 때 두 번째 Dial은 실패해야 함
	t.Run("busy", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws1 := dial(t)
		defer ws1.CloseNow() // 핸드셰이크 대기 없이 즉시 종료(핸들러는 vncWaitTO 만료 시 정리)
		if _, _, err := websocket.Dial(ctx, wsURL, nil); err == nil {
			t.Fatal("second concurrent /vnc must be rejected")
		}
	})
}
