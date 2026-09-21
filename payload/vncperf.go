package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"sync"
	"time"
)

var errEmptyRect = errors.New("empty rect")

// capture 풀: 풀화면 BGRA→RGBA 변환과 JPEG 버퍼의 할당/GC 지연을 줄인다.
// 해상도는 그대로 유지하고 압축 경로의 재할당만 제거한다.
var (
	rgbaPool    sync.Pool // []byte, W*H*4 이상
	jpegBufPool sync.Pool // *bytes.Buffer
)

func bgraToRGBA(dst, src []byte) {
	for i := 0; i < len(src); i += 4 {
		dst[i], dst[i+1], dst[i+2], dst[i+3] = src[i+2], src[i+1], src[i], 255 // BGRA→RGBA
	}
}

func pooledRGBA(n int) ([]byte, func()) {
	if v := rgbaPool.Get(); v != nil {
		if b := v.([]byte); len(b) >= n {
			return b[:n], func() { rgbaPool.Put(b) }
		}
	}
	b := make([]byte, n)
	return b, func() { rgbaPool.Put(b) }
}

func pooledJPEGBuffer() (*bytes.Buffer, func()) {
	if v := jpegBufPool.Get(); v != nil {
		if b, ok := v.(*bytes.Buffer); ok {
			b.Reset()
			return b, func() { jpegBufPool.Put(b) }
		}
	}
	b := new(bytes.Buffer)
	return b, func() { jpegBufPool.Put(b) }
}

// jpegQuality: 해상도 유지 제약 하에 전송량을 줄이기 위한 압축률.
// 기존 grab()의 하드코딩 80에서 낮춰 인코딩/전송 지연을 줄인다.
var jpegQuality = 65

type furRect struct {
	x, y, w, h int
}

func encodeJPEG(img image.Image, quality int) ([]byte, error) {
	buf, release := pooledJPEGBuffer()
	defer release()
	if err := jpeg.Encode(buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	return out, nil
}

// encodeRect: 풀화면 RGBA에서 요청 영역만 잘라 JPEG 인코딩.
// FUR의 x,y,w,h를 존중해 부분 업데이트 전송량을 줄인다(해상도 자체는 유지).
func encodeRect(src *image.RGBA, r furRect, quality int) ([]byte, error) {
	W, H := src.Rect.Dx(), src.Rect.Dy()
	r = clampRect(r, W, H)
	if r.w <= 0 || r.h <= 0 {
		return nil, errEmptyRect
	}
	ox, oy := src.Rect.Min.X, src.Rect.Min.Y
	sub := src.SubImage(image.Rect(ox+r.x, oy+r.y, ox+r.x+r.w, oy+r.y+r.h))
	return encodeJPEG(sub, quality)
}

func parseFURReq(req [9]byte, W, H int) furRect {
	r := furRect{
		x: int(binary.BigEndian.Uint16(req[1:3])),
		y: int(binary.BigEndian.Uint16(req[3:5])),
		w: int(binary.BigEndian.Uint16(req[5:7])),
		h: int(binary.BigEndian.Uint16(req[7:9])),
	}
	return clampRect(r, W, H)
}

func unionRect(a, b furRect) furRect {
	if a.w <= 0 || a.h <= 0 {
		return b
	}
	if b.w <= 0 || b.h <= 0 {
		return a
	}
	x := min(a.x, b.x)
	y := min(a.y, b.y)
	x2 := max(a.x+a.w, b.x+b.w)
	y2 := max(a.y+a.h, b.y+b.h)
	return furRect{x: x, y: y, w: x2 - x, h: y2 - y}
}

func clampRect(r furRect, W, H int) furRect {
	if r.w <= 0 || r.h <= 0 {
		return r
	}
	if r.x < 0 {
		r.w += r.x
		r.x = 0
	}
	if r.y < 0 {
		r.h += r.y
		r.y = 0
	}
	if r.x >= W || r.y >= H {
		return furRect{x: r.x, y: r.y}
	}
	if r.w > W-r.x {
		r.w = W - r.x
	}
	if r.h > H-r.y {
		r.h = H - r.y
	}
	if r.w < 0 {
		r.w = 0
	}
	if r.h < 0 {
		r.h = 0
	}
	return r
}

// pendingMsg: tryCoalesceFUR가 FUR가 아닌 메시지를 미리 읽었을 때 보관.
// rfbServe 루프가 다음 반복에서 먼저 처리해 입력 손실을 막는다.
type pendingMsg struct {
	typ  byte
	data []byte // 타입 바이트 제외 나머지 페이로드
}

// furCoalesceWindow: 버스트 FUR를 모으는 비차단 대기 시간.
// 데이터가 없으면 즉시 타임아웃으로 끝나 추가 지연을 만들지 않는다.
var furCoalesceWindow = 5 * time.Millisecond

func readClientPayload(typ byte, r io.Reader) ([]byte, error) {
	switch typ {
	case 0: // SetPixelFormat: 3 pad + 16
		buf := make([]byte, 19)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case 2: // SetEncodings: 1 pad + count + 4*count
		var hdr [3]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[1:3]))
		buf := make([]byte, 3+4*n)
		copy(buf, hdr[:])
		if _, err := io.ReadFull(r, buf[3:]); err != nil {
			return nil, err
		}
		return buf, nil
	case 3: // FramebufferUpdateRequest
		buf := make([]byte, 9)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case 4: // KeyEvent
		buf := make([]byte, 7)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case 5: // PointerEvent
		buf := make([]byte, 5)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case 6: // ClientCutText: 3 pad + len + data
		var hdr [7]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint32(hdr[3:7]))
		buf := make([]byte, 7+n)
		copy(buf, hdr[:])
		if n > 0 {
			if _, err := io.ReadFull(r, buf[7:]); err != nil {
				return nil, err
			}
		}
		return buf, nil
	default:
		return nil, fmt.Errorf("unknown client message %d", typ)
	}
}

// tryCoalesceFUR: 이미 읽은 FUR 뒤에 대기 중인 FUR 버스트를 합친다.
// deadline을 지원하지 않는 Reader면 first를 그대로 반환한다.
// FUR가 아닌 메시지를 만나면 소비하지 않고 pending으로 반환한다.
func tryCoalesceFUR(rw io.Reader, first furRect, W, H int) (furRect, *pendingMsg) {
	d, ok := rw.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		return first, nil
	}
	rect := first
	for i := 0; i < 8; i++ {
		_ = d.SetReadDeadline(time.Now().Add(furCoalesceWindow))
		var t [1]byte
		if _, err := io.ReadFull(rw, t[:]); err != nil {
			break
		}
		if t[0] != 3 {
			_ = d.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			data, err := readClientPayload(t[0], rw)
			_ = d.SetReadDeadline(time.Time{})
			if err != nil {
				break
			}
			return rect, &pendingMsg{typ: t[0], data: data}
		}
		var req [9]byte
		if _, err := io.ReadFull(rw, req[:]); err != nil {
			break
		}
		rect = unionRect(rect, parseFURReq(req, W, H))
	}
	_ = d.SetReadDeadline(time.Time{})
	return rect, nil
}
