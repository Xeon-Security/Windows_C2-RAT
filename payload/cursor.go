package main

import (
	"encoding/binary"
	"io"
	"time"
	"unsafe"
)

// RichCursor pseudo-encoding (-239 = 0xFFFFFF11)
const encCursor = uint32(0xFFFFFF11)

const cursorShowing = 0x00000001

type cursorInfoT struct {
	Size    uint32
	Flags   uint32
	HCursor uintptr
	X       int32
	Y       int32
}

type iconInfoT struct {
	IsIcon   int32
	HotX     uint32
	HotY     uint32
	HbmMask  uintptr
	HbmColor uintptr
}

// BITMAP (amd64): 4×i32 + 2×u16 + 4B pad + 포인터 = 32B
type bitmap struct {
	Type       int32
	Width      int32
	Height     int32
	WidthBytes int32
	Planes     uint16
	BitsPixel  uint16
	Bits       unsafe.Pointer
}

var (
	getCursorInfo = user32dll.NewProc("GetCursorInfo")
	getIconInfo   = user32dll.NewProc("GetIconInfo")
	getObj        = gdi32dll.NewProc("GetObjectW")
	getDIBits     = gdi32dll.NewProc("GetDIBits")
)

// cursorState: 마지막으로 전송한 커서 핸들/핫스팟(변경 시에만 재전송)
type cursorState struct {
	sent  bool
	lastH uintptr
	lastX uint32
	lastY uint32
	at    time.Time
}

// cursorShape: 현재 커서의 BGRA 픽셀 + AND 마스크(BGRA로 확장) + 핫스팟/크기
type cursorShape struct {
	pixels []byte // w*h*4, B,G,R,X (RFB RichCursor 규약)
	mono   []byte // w*h*4, AND 마스크(0이면 불투명)
	hotX   uint32
	hotY   uint32
	w, h   int
}

// visibleCursor: 표시 중인 커서 핸들만 싸게 얻는다(비트맵은 읽지 않음).
func visibleCursor() (uintptr, bool) {
	var ci cursorInfoT
	ci.Size = uint32(unsafe.Sizeof(ci))
	r, _, _ := getCursorInfo.Call(uintptr(unsafe.Pointer(&ci)))
	if r == 0 || ci.Flags&cursorShowing == 0 || ci.HCursor == 0 {
		return 0, false
	}
	return ci.HCursor, true
}

// readCursorShape: GetIconInfo → GetDIBits로 커서 모양을 읽는다.
func readCursorShape(hcur uintptr) (cursorShape, bool) {
	var ii iconInfoT
	r, _, _ := getIconInfo.Call(hcur, uintptr(unsafe.Pointer(&ii)))
	if r == 0 {
		return cursorShape{}, false
	}
	defer func() {
		if ii.HbmMask != 0 {
			deleteObj.Call(ii.HbmMask)
		}
		if ii.HbmColor != 0 {
			deleteObj.Call(ii.HbmColor)
		}
	}()

	var bm bitmap
	if r, _, _ = getObj.Call(ii.HbmMask, uintptr(unsafe.Sizeof(bm)), uintptr(unsafe.Pointer(&bm))); r == 0 {
		return cursorShape{}, false
	}
	w, h := int(bm.Width), int(bm.Height)
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return cursorShape{}, false
	}

	mono := readDIB(ii.HbmMask, w, h)
	if mono == nil {
		return cursorShape{}, false
	}
	pixels := mono // 색 비트맵이 없으면(모노 커서) 마스크 기반 검정 커서로 대체
	if ii.HbmColor != 0 {
		if px := readDIB(ii.HbmColor, w, h); px != nil {
			pixels = px
		}
	}
	hotX, hotY := ii.HotX, ii.HotY
	if hotX >= uint32(w) || hotY >= uint32(h) {
		hotX, hotY = 0, 0
	}
	return cursorShape{pixels: pixels, mono: mono, hotX: hotX, hotY: hotY, w: w, h: h}, true
}

// readDIB: 비트맵을 top-down 32bpp BGRA로 읽는다. GetDIBits는 실제 DC가 필요하다.
func readDIB(hbm uintptr, w, h int) []byte {
	hdc, _, _ := getDC.Call(0)
	if hdc == 0 {
		return nil
	}
	defer releaseDC.Call(0, hdc)
	var bmi bmiHeader
	bmi.BiSize = 40
	bmi.BiWidth = int32(w)
	bmi.BiHeight = int32(-h) // top-down
	bmi.BiPlanes = 1
	bmi.BiBitCount = 32
	bmi.BiCompression = 0 // BI_RGB
	buf := make([]byte, w*h*4)
	r, _, _ := getDIBits.Call(hdc, hbm, 0, uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bmi)), 0)
	if r == 0 {
		return nil
	}
	return buf
}

// buildCursorMask: RFB 비트마스크(행 stride=(w+7)/8, MSB-first, 1=불투명) 생성.
// 색 비트맵에 알파가 있으면 알파 기준, 없으면 AND 마스크 0비트를 불투명으로 본다.
func buildCursorMask(w, h int, alpha, mono []byte) []byte {
	stride := (w + 7) / 8
	mask := make([]byte, stride*h)
	useAlpha := false
	for i := 3; i < len(alpha); i += 4 {
		if alpha[i] != 0 {
			useAlpha = true
			break
		}
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 4
			opaque := false
			if useAlpha {
				opaque = alpha[i+3] >= 128
			} else {
				opaque = mono[i]|mono[i+1]|mono[i+2] == 0
			}
			if opaque {
				mask[y*stride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	return mask
}

// writeCursorUpdate: FramebufferUpdate 1개 rect, encoding = RichCursor(-239).
// rect x,y = 핫스팟, 본문 = BGRX 픽셀 w*h*4 + 비트마스크 ceil(w/8)*h.
func writeCursorUpdate(out io.Writer, cw, ch int, hotX, hotY uint32, pixels, mono []byte) error {
	mask := buildCursorMask(cw, ch, pixels, mono)
	buf := make([]byte, 0, 16+len(pixels)+len(mask))
	buf = append(buf, 0, 0, 0, 1) // type=0, pad, nrects=1
	buf = binary.BigEndian.AppendUint16(buf, uint16(hotX))
	buf = binary.BigEndian.AppendUint16(buf, uint16(hotY))
	buf = binary.BigEndian.AppendUint16(buf, uint16(cw))
	buf = binary.BigEndian.AppendUint16(buf, uint16(ch))
	buf = binary.BigEndian.AppendUint32(buf, encCursor)
	buf = append(buf, pixels...)
	buf = append(buf, mask...)
	_, err := out.Write(buf)
	return err
}

// sendCursorIfChanged: 커서가 바뀌었을 때만 RichCursor 업데이트를 보낸다.
// 핸들이 그대로이고 1초가 지나지 않았으면 비트맵 재읽기를 생략한다
// (핸들이 유지되는 애니메이션 커서는 1초마다 갱신됨).
func sendCursorIfChanged(out io.Writer, st *cursorState) error {
	h, ok := visibleCursor()
	if !ok {
		return nil
	}
	if st.sent && h == st.lastH && time.Since(st.at) < time.Second {
		return nil
	}
	cs, ok := readCursorShape(h)
	if !ok {
		return nil
	}
	if err := writeCursorUpdate(out, cs.w, cs.h, cs.hotX, cs.hotY, cs.pixels, cs.mono); err != nil {
		return err
	}
	st.sent, st.lastH, st.lastX, st.lastY, st.at = true, h, cs.hotX, cs.hotY, time.Now()
	return nil
}
