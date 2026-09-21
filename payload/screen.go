package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"image"
	"log"
	"net"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
)

var (
	getDC      = user32dll.NewProc("GetDC")
	createDC   = gdi32dll.NewProc("CreateCompatibleDC")
	deleteDC   = gdi32dll.NewProc("DeleteDC")
	releaseDC  = user32dll.NewProc("ReleaseDC")
	getCaps    = gdi32dll.NewProc("GetDeviceCaps")
	stretchBlt = gdi32dll.NewProc("StretchBlt")
	createDIB  = gdi32dll.NewProc("CreateDIBSection")
	selectObj  = gdi32dll.NewProc("SelectObject")
	deleteObj  = gdi32dll.NewProc("DeleteObject")
)

type bmiHeader struct {
	BiSize         uint32
	BiWidth        int32
	BiHeight       int32
	BiPlanes       uint16
	BiBitCount     uint16
	BiCompression  uint32
	BiSizeImage    uint32
	BiXPels        int32
	BiYPels        int32
	BiClrUsed      uint32
	BiClrImportant uint32
}

// capture 풀: 풀화면 BGRA→RGBA 변환과 JPEG 버퍼의 할당/GC 지연을 줄인다.
// 해상도는 그대로 유지하고 압축 경로의 재할당만 제거한다.
// (풀 정의는 vncperf.go에 있음)

// captureRGBA: 주 모니터를 32bpp top-down DIB에 StretchBlt 후 RGBA로 변환.
// 호출자는 사용 후 release()를 호출해 버퍼를 풀에 반환해야 한다.
func captureRGBA() (*image.RGBA, func(), int, int, error) {
	noop := func() {}
	hdc, _, _ := getDC.Call(0)
	w, _, _ := getCaps.Call(hdc, 8)  // HORZRES
	h, _, _ := getCaps.Call(hdc, 10) // VERTRES
	if w == 0 || h == 0 {
		releaseDC.Call(0, hdc)
		return nil, noop, 0, 0, fmt.Errorf("display caps failed")
	}
	W, H := int(w), int(h)
	mdc, _, _ := createDC.Call(hdc)
	var bmi bmiHeader
	bmi.BiSize = 40
	bmi.BiWidth = int32(W)
	bmi.BiHeight = int32(-H) // top-down
	bmi.BiPlanes = 1
	bmi.BiBitCount = 32
	var bits unsafe.Pointer
	dib, _, _ := createDIB.Call(mdc, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if dib == 0 || bits == nil {
		deleteDC.Call(mdc)
		releaseDC.Call(0, hdc)
		return nil, noop, 0, 0, fmt.Errorf("CreateDIBSection failed")
	}
	old, _, _ := selectObj.Call(mdc, dib)
	stretchBlt.Call(mdc, 0, 0, uintptr(W), uintptr(H), hdc, 0, 0, uintptr(W), uintptr(H), 0x00CC0020) // SRCCOPY
	raw := unsafe.Slice((*byte)(bits), W*H*4)
	rgba, release := pooledRGBA(len(raw))
	bgraToRGBA(rgba, raw)
	selectObj.Call(mdc, old)
	deleteObj.Call(dib)
	deleteDC.Call(mdc)
	releaseDC.Call(0, hdc)
	img := &image.RGBA{Pix: rgba, Stride: W * 4, Rect: image.Rect(0, 0, W, H)}
	return img, release, W, H, nil
}

// grab: 풀화면 캡처 후 jpegQuality로 JPEG 인코딩
func grab() ([]byte, error) {
	img, release, _, _, err := captureRGBA()
	if err != nil {
		return nil, err
	}
	defer release()
	return encodeJPEG(img, jpegQuality)
}

// grabRegion: 풀화면 캡처 후 요청 영역만 JPEG 인코딩.
// 빈 영역이면 풀화면으로 폴백한다. 반환 rect는 클램프된 실제 영역이다.
func grabRegion(r furRect) ([]byte, furRect, int, int, error) {
	img, release, W, H, err := captureRGBA()
	if err != nil {
		return nil, r, 0, 0, err
	}
	defer release()
	if r.w <= 0 || r.h <= 0 {
		r = furRect{x: 0, y: 0, w: W, h: H}
	} else {
		r = clampRect(r, W, H)
	}
	if r.w <= 0 || r.h <= 0 {
		return nil, r, W, H, errEmptyRect
	}
	var jpg []byte
	if r.w == W && r.h == H && r.x == 0 && r.y == 0 {
		jpg, err = encodeJPEG(img, jpegQuality)
	} else {
		jpg, err = encodeRect(img, r, jpegQuality)
	}
	if err != nil {
		return nil, r, W, H, err
	}
	return jpg, r, W, H, nil
}

// shoot: 캡처 → 세션키 암호화 → QUIC(UDP/443) 스트림으로 서버에 전송
func (c *client) shoot() {
	jpg, err := grab()
	if err != nil {
		log.Printf("capture: %v", err)
		return
	}
	sid, ciph := c.getSession()
	if ciph == nil {
		return
	}
	plain, err := ciph.Seal(jpg)
	if err != nil {
		log.Printf("capture seal: %v", err)
		return
	}
	buf := make([]byte, 2+1+4+len(plain))
	binary.BigEndian.PutUint16(buf[0:2], sid)
	buf[2] = 0 // kind: 화면 프레임
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(plain)))
	copy(buf[7:], plain)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, net.JoinHostPort(c.host.String(), "443"),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		log.Printf("quic: %v", err)
		return
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		log.Printf("quic stream: %v", err)
		return
	}
	if _, err := st.Write(buf); err != nil {
		log.Printf("quic write: %v", err)
		return
	}
	st.Close()
	log.Printf("frame sent: %d bytes", len(jpg))
}
