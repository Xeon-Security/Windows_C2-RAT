package main

import (
	"encoding/binary"
	"image"
	"image/color"
	"testing"
	"time"
)

func testImage(w, h int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x % 256), uint8(y % 256), 128, 255})
		}
	}
	return img
}

// 낮은 품질이 더 작은 바이트를 만들어야 한다(지연=전송량).
func TestEncodeJPEGQualitySmaller(t *testing.T) {
	img := testImage(320, 200)
	hi, err := encodeJPEG(img, 80)
	if err != nil {
		t.Fatal(err)
	}
	lo, err := encodeJPEG(img, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(lo) >= len(hi) {
		t.Fatalf("want q60 < q80, got %d >= %d", len(lo), len(hi))
	}
}

func TestParseFURReqClampsToScreen(t *testing.T) {
	// x=1900 w=400 on 1920 wide -> clamp to 1900,20
	var req [9]byte
	req[0] = 1
	putU16(req[1:3], 1900)
	putU16(req[3:5], 0)
	putU16(req[5:7], 400)
	putU16(req[7:9], 1080)
	r := parseFURReq(req, 1920, 1080)
	if r.x != 1900 || r.w != 20 || r.y != 0 || r.h != 1080 {
		t.Fatalf("clamped %+v", r)
	}
}

func putU16(b []byte, v int) { binary.BigEndian.PutUint16(b, uint16(v)) }

func TestUnionRect(t *testing.T) {
	a := furRect{x: 0, y: 0, w: 100, h: 100}
	b := furRect{x: 50, y: 50, w: 100, h: 100}
	u := unionRect(a, b)
	if u.x != 0 || u.y != 0 || u.w != 150 || u.h != 150 {
		t.Fatalf("union %+v", u)
	}
}

func TestClampRect(t *testing.T) {
	r := clampRect(furRect{x: -10, y: -5, w: 2000, h: 2000}, 1920, 1080)
	if r.x != 0 || r.y != 0 || r.w != 1920 || r.h != 1080 {
		t.Fatalf("clamp %+v", r)
	}
	if r := clampRect(furRect{x: 10, y: 10, w: 0, h: 0}, 1920, 1080); r.w != 0 || r.h != 0 {
		t.Fatalf("empty %+v", r)
	}
}

// 요청 영역만 인코딩하면 풀화면보다 작아야 한다(부분 업데이트 절감).
func TestEncodeRectSmallerThanFull(t *testing.T) {
	src := testImage(320, 200).(*image.RGBA)
	full, err := encodeJPEG(src, 65)
	if err != nil {
		t.Fatal(err)
	}
	part, err := encodeRect(src, furRect{x: 0, y: 0, w: 160, h: 100}, 65)
	if err != nil {
		t.Fatal(err)
	}
	if len(part) >= len(full) {
		t.Fatalf("want part < full, got %d >= %d", len(part), len(full))
	}
	// 범위를 벗어난 rect는 클램프되어 성공해야 한다.
	if _, err := encodeRect(src, furRect{x: 300, y: 0, w: 100, h: 100}, 65); err != nil {
		t.Fatalf("clamped rect: %v", err)
	}
}

type burstReader struct {
	buf []byte
	pos int
}

func (b *burstReader) Read(p []byte) (int, error) {
	if b.pos >= len(b.buf) {
		return 0, errTimeout{}
	}
	n := copy(p, b.buf[b.pos:])
	b.pos += n
	return n, nil
}
func (b *burstReader) SetReadDeadline(t time.Time) error { return nil }

type errTimeout struct{}

func (errTimeout) Error() string   { return "timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

// 대기 중인 FUR 버스트는 합쳐져야 하고, 입력 메시지는 보존되어야 한다.
func TestTryCoalesceUnionsBurst(t *testing.T) {
	var buf []byte
	// FUR(3) + req(0,0,100,100)
	buf = append(buf, 3, 0, 0, 0, 0, 0, 0, 100, 0, 100)
	// FUR(3) + req(50,50,100,100)
	buf = append(buf, 3, 0, 0, 50, 0, 50, 0, 100, 0, 100)
	r := &burstReader{buf: buf}
	first := furRect{x: 0, y: 0, w: 100, h: 100}
	u, pend := tryCoalesceFUR(r, first, 320, 200)
	if u.x != 0 || u.y != 0 || u.w != 150 || u.h != 150 {
		t.Fatalf("union %+v pend %+v", u, pend)
	}
	if pend != nil {
		t.Fatalf("want no pending, got %+v", pend)
	}
}

func TestTryCoalescePreservesInput(t *testing.T) {
	var buf []byte
	// PointerEvent(5) + 5바이트
	buf = append(buf, 5, 1, 0, 10, 0, 20)
	r := &burstReader{buf: buf}
	first := furRect{x: 0, y: 0, w: 100, h: 100}
	u, pend := tryCoalesceFUR(r, first, 320, 200)
	if u != first {
		t.Fatalf("rect changed %+v", u)
	}
	if pend == nil || pend.typ != 5 || len(pend.data) != 5 {
		t.Fatalf("pending %+v", pend)
	}
}
