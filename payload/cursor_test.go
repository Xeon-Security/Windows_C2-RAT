package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// noVNC core/rfb.js _handleCursor 규약:
//
//	rect x,y = 핫스팟, w,h = 커서 크기, 본문 = BGRX 픽셀(w*h*4) + 비트마스크(ceil(w/8)*h, MSB-first, 1=불투명)
func TestWriteCursorUpdateLayout(t *testing.T) {
	const w, h = 3, 2

	// 1) 알파가 있는 경로: (x=1,y=0)만 alpha=255 → 불투명
	pixels := make([]byte, w*h*4)
	mono := make([]byte, w*h*4)
	pixels[(0*w+1)*4+3] = 255
	var b bytes.Buffer
	if err := writeCursorUpdate(&b, w, h, 1, 2, pixels, mono); err != nil {
		t.Fatal(err)
	}
	p := b.Bytes()
	if p[0] != 0 || p[1] != 0 || binary.BigEndian.Uint16(p[2:4]) != 1 {
		t.Fatalf("update hdr %v", p[:4])
	}
	if binary.BigEndian.Uint16(p[4:6]) != 1 || binary.BigEndian.Uint16(p[6:8]) != 2 {
		t.Fatalf("hotspot %v", p[4:8])
	}
	if binary.BigEndian.Uint16(p[8:10]) != w || binary.BigEndian.Uint16(p[10:12]) != h {
		t.Fatalf("size %v", p[8:12])
	}
	if got := binary.BigEndian.Uint32(p[12:16]); got != 0xFFFFFF11 {
		t.Fatalf("encoding %#x", got)
	}
	body := p[16:]
	if want := w*h*4 + (w+7)/8*h; len(body) != want {
		t.Fatalf("body len %d want %d", len(body), want)
	}
	if !bytes.Equal(body[:w*h*4], pixels) {
		t.Fatal("pixel payload")
	}
	mask := body[w*h*4:]
	if mask[0] != 0x40 || mask[1] != 0 {
		t.Fatalf("mask %#x %#x (want 0x40 0x00)", mask[0], mask[1])
	}

	// 2) 알파가 전부 0이면 AND 마스크(0=불투명) 기준: (0,0)만 불투명
	plain := make([]byte, w*h*4)
	mono2 := make([]byte, w*h*4)
	mono2[(0*w+1)*4] = 0xFF // (1,0) 투명
	mono2[(0*w+2)*4] = 0xFF // (2,0) 투명
	b.Reset()
	if err := writeCursorUpdate(&b, w, h, 0, 0, plain, mono2); err != nil {
		t.Fatal(err)
	}
	mask2 := b.Bytes()[16+w*h*4:]
	if mask2[0] != 0x80 {
		t.Fatalf("mono mask %#x (want 0x80)", mask2[0])
	}
}

// 네이티브 프로브: 실제 커서를 읽어 크기/버퍼/마스크가 유효한지 확인(비파괴)
func TestReadCursor(t *testing.T) {
	hcur, ok := visibleCursor()
	if !ok {
		t.Skip("표시 중인 커서 없음(헤드리스/숨김)")
	}
	cs, ok := readCursorShape(hcur)
	if !ok {
		t.Fatalf("readCursorShape 실패 (hcur=%#x)", hcur)
	}
	if cs.w <= 0 || cs.h <= 0 || cs.w > 256 || cs.h > 256 {
		t.Fatalf("size %dx%d", cs.w, cs.h)
	}
	if len(cs.pixels) != cs.w*cs.h*4 || len(cs.mono) != cs.w*cs.h*4 {
		t.Fatalf("buffers px=%d mono=%d", len(cs.pixels), len(cs.mono))
	}
	if cs.hotX >= uint32(cs.w) || cs.hotY >= uint32(cs.h) {
		t.Fatalf("hotspot %d,%d", cs.hotX, cs.hotY)
	}
	mask := buildCursorMask(cs.w, cs.h, cs.pixels, cs.mono)
	if len(mask) != (cs.w+7)/8*cs.h {
		t.Fatalf("mask len %d", len(mask))
	}
	opaque := false
	for _, m := range mask {
		if m != 0 {
			opaque = true
			break
		}
	}
	if !opaque {
		t.Fatal("커서 마스크가 전부 투명")
	}
	_ = unsafe.Sizeof(cursorInfoT{}) // 구조체 크기 고정(24B) — CURSORINFO 규약
}
