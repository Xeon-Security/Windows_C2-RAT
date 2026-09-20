package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"image"
	"image/jpeg"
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

// grab: 주 모니터를 32bpp top-down DIB에 StretchBlt 후 JPEG 인코딩
func grab() ([]byte, error) {
	hdc, _, _ := getDC.Call(0)
	w, _, _ := getCaps.Call(hdc, 8)  // HORZRES
	h, _, _ := getCaps.Call(hdc, 10) // VERTRES
	if w == 0 || h == 0 {
		releaseDC.Call(0, hdc)
		return nil, fmt.Errorf("display caps failed")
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
		return nil, fmt.Errorf("CreateDIBSection failed")
	}
	old, _, _ := selectObj.Call(mdc, dib)
	stretchBlt.Call(mdc, 0, 0, uintptr(W), uintptr(H), hdc, 0, 0, uintptr(W), uintptr(H), 0x00CC0020) // SRCCOPY
	raw := unsafe.Slice((*byte)(bits), W*H*4)
	rgba := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		rgba[i], rgba[i+1], rgba[i+2], rgba[i+3] = raw[i+2], raw[i+1], raw[i], 255 // BGRA→RGBA
	}
	selectObj.Call(mdc, old)
	deleteObj.Call(dib)
	deleteDC.Call(mdc)
	releaseDC.Call(0, hdc)
	img := &image.RGBA{Pix: rgba, Stride: W * 4, Rect: image.Rect(0, 0, W, H)}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// shoot: 캡처 → 세션키 암호화 → QUIC(UDP/443) 스트림으로 서버에 전송
func (c *client) shoot() {
	jpg, err := grab()
	if err != nil {
		log.Printf("capture: %v", err)
		return
	}
	plain, err := c.cipher.Seal(jpg)
	if err != nil {
		log.Printf("capture seal: %v", err)
		return
	}
	buf := make([]byte, 2+1+4+len(plain))
	binary.BigEndian.PutUint16(buf[0:2], c.sid)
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
