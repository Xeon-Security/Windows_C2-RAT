package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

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
