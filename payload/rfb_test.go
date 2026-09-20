package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// rfbServe의 핸드셰이크만 검증: 클라이언트 역할을 스크립트로 수행
func TestRFBHandshake(t *testing.T) {
	srv, cli := net.Pipe()
	go func() {
		_ = rfbHandshake(srv, 1920, 1080, "TESTPC")
	}()
	ver := make([]byte, 12)
	if _, err := io.ReadFull(cli, ver); err != nil {
		t.Fatal(err)
	}
	if string(ver) != "RFB 003.008\n" {
		t.Fatalf("version %q", ver)
	}
	if _, err := cli.Write([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	sec := make([]byte, 2)
	if _, err := io.ReadFull(cli, sec); err != nil {
		t.Fatal(err)
	}
	if sec[0] != 1 || sec[1] != 1 {
		t.Fatalf("security list %v", sec)
	}
	if _, err := cli.Write([]byte{1}); err != nil { // None 선택
		t.Fatal(err)
	}
	res := make([]byte, 4)
	if _, err := io.ReadFull(cli, res); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(res) != 0 {
		t.Fatal("security result")
	}
	if _, err := cli.Write([]byte{1}); err != nil { // ClientInit
		t.Fatal(err)
	}
	si := make([]byte, 24+len("TESTPC"))
	if _, err := io.ReadFull(cli, si); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(si[0:2]) != 1920 || binary.BigEndian.Uint16(si[2:4]) != 1080 {
		t.Fatalf("size %v", si[:4])
	}
	// brief 원문은 si[3](=height 상위 바이트)을 검사했으나, 픽셀 포맷 플래그는
	// si[4]부터 시작하는 16B 안의 offset 2,3 즉 si[6](big-endian=0), si[7](true-colour=1)이다.
	if si[4] != 32 || si[5] != 24 || si[6] != 0 || si[7] != 1 {
		t.Fatalf("pixel format %v", si[4:20])
	}
	if got := binary.BigEndian.Uint32(si[20:24]); got != uint32(len("TESTPC")) {
		t.Fatalf("name len %d", got)
	}
	if !bytes.Equal(si[24:], []byte("TESTPC")) {
		t.Fatalf("name %q", si[24:])
	}
}

func TestTightJPEGLayout(t *testing.T) {
	// noVNC core/decoders/tight.js:357-385 의 compact length 해독을 그대로 재현
	decodeLen := func(t *testing.T, p []byte, off int) (int, int) {
		t.Helper()
		b0 := int(p[off])
		n := b0 & 0x7F
		used := 1
		if b0&0x80 != 0 {
			b1 := int(p[off+1])
			n |= (b1 & 0x7F) << 7
			used = 2
			if b1&0x80 != 0 {
				n |= int(p[off+2]) << 14
				used = 3
			}
		}
		return n, used
	}

	for _, size := range []int{4, 200, 20000} {
		jpg := bytes.Repeat([]byte{0xFF}, size)
		jpg[0], jpg[1] = 0xD8, 0xFF
		var b bytes.Buffer
		if err := writeTightJPEG(&b, 1, 2, 640, 480, jpg); err != nil {
			t.Fatal(err)
		}
		p := b.Bytes()
		if p[0] != 0 || p[1] != 0 || binary.BigEndian.Uint16(p[2:4]) != 1 {
			t.Fatalf("size %d: update hdr %v", size, p[:4])
		}
		if binary.BigEndian.Uint16(p[4:6]) != 1 || binary.BigEndian.Uint16(p[6:8]) != 2 ||
			binary.BigEndian.Uint16(p[8:10]) != 640 || binary.BigEndian.Uint16(p[10:12]) != 480 {
			t.Fatalf("size %d: rect %v", size, p[4:12])
		}
		if binary.BigEndian.Uint32(p[12:16]) != 7 {
			t.Fatalf("size %d: encoding %v", size, p[12:16])
		}
		if p[16] != 0x90 {
			t.Fatalf("size %d: tight ctrl %#x", size, p[16])
		}
		n, used := decodeLen(t, p, 17)
		if n != size {
			t.Fatalf("size %d: compact len decodes to %d (used %d)", size, n, used)
		}
		if !bytes.Equal(p[17+used:], jpg) {
			t.Fatalf("size %d: jpeg payload", size)
		}
		if len(p) != 17+used+size {
			t.Fatalf("size %d: total %d, want %d", size, len(p), 17+used+size)
		}
	}

	// compact length 최대치(0x3FFFFF) 초과는 거부
	var b bytes.Buffer
	if err := writeTightJPEG(&b, 0, 0, 1, 1, make([]byte, 0x400000)); err == nil {
		t.Fatal("want too-large error")
	}
}
