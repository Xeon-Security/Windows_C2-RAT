package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	rfbVersion = "RFB 003.008\n"
	encTight   = 7 // Tight encoding
)

var vkKeyScan = user32dll.NewProc("VkKeyScanW")

// serveVNC: QUIC 스트림을 열고 kind=1(RFB)로 표시한 뒤 RFB 세션을 서비스
func (c *client) serveVNC() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, net.JoinHostPort(c.host.String(), "443"),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		log.Printf("vnc quic: %v", err)
		return
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		log.Printf("vnc stream: %v", err)
		return
	}
	sid, _ := c.getSession()
	var hdr [3]byte
	binary.BigEndian.PutUint16(hdr[0:2], sid)
	hdr[2] = 1 // kind: RFB
	if _, err := st.Write(hdr[:]); err != nil {
		log.Printf("vnc write: %v", err)
		return
	}
	if err := rfbServe(st); err != nil {
		log.Printf("vnc: %v", err)
	}
}

// screenWH: 주 모니터 해상도. GDI 핸들은 즉시 반환.
func screenWH() (int, int, error) {
	hdc, _, _ := getDC.Call(0)
	if hdc == 0 {
		return 0, 0, fmt.Errorf("GetDC failed")
	}
	defer releaseDC.Call(0, hdc)
	w, _, _ := getCaps.Call(hdc, 8)  // HORZRES
	h, _, _ := getCaps.Call(hdc, 10) // VERTRES
	if w == 0 || h == 0 {
		return 0, 0, fmt.Errorf("display caps failed")
	}
	return int(w), int(h), nil
}

// rfbServe: RFB 3.8 핸드셰이크 후 클라이언트 메시지 루프
// 지연 단축: FUR 버스트 병합 + 요청 영역만 JPEG 인코딩(해상도 유지) + 풀 재사용.
func rfbServe(rw io.ReadWriter) error {
	w, h, err := screenWH()
	if err != nil {
		return err
	}
	if err := rfbHandshake(rw, uint16(w), uint16(h), hostname()); err != nil {
		return err
	}
	var last byte
	var wantCursor bool
	var cur cursorState
	var pending *pendingMsg
	for {
		var typ byte
		var pre []byte
		if pending != nil {
			typ, pre, pending = pending.typ, pending.data, nil
		} else {
			var t [1]byte
			if _, err := io.ReadFull(rw, t[:]); err != nil {
				return err
			}
			typ = t[0]
		}
		switch typ {
		case 0: // SetPixelFormat: 3 pad + 16 pixel format
			if pre != nil {
				continue
			}
			if err := skipN(rw, 19); err != nil {
				return err
			}
		case 2: // SetEncodings: 1 pad + count u16 + 4*count (RichCursor 요청 여부 확인)
			var buf []byte
			if pre != nil {
				buf = pre
			} else {
				var hdr [3]byte
				if _, err := io.ReadFull(rw, hdr[:]); err != nil {
					return err
				}
				n := int(binary.BigEndian.Uint16(hdr[1:3]))
				buf = make([]byte, 3+4*n)
				copy(buf, hdr[:])
				if _, err := io.ReadFull(rw, buf[3:]); err != nil {
					return err
				}
			}
			n := int(binary.BigEndian.Uint16(buf[1:3]))
			for i := 0; i < n; i++ {
				if binary.BigEndian.Uint32(buf[3+4*i:]) == encCursor {
					wantCursor = true
				}
			}
		case 3: // FramebufferUpdateRequest: incremental + x,y,w,h
			var req [9]byte
			if pre != nil {
				copy(req[:], pre[:9])
			} else if _, err := io.ReadFull(rw, req[:]); err != nil {
				return err
			}
			rect := parseFURReq(req, w, h)
			merged, pend := tryCoalesceFUR(rw, rect, w, h)
			rect = merged
			if pend != nil {
				pending = pend
			}
			jpg, actual, _, _, err := grabRegion(rect)
			if err != nil {
				log.Printf("vnc grab: %v", err)
				if _, err := rw.Write([]byte{0, 0, 0, 0}); err != nil { // 0-rect update: 클라이언트 재요청 유지
					return err
				}
				continue
			}
			if wantCursor {
				if err := sendCursorIfChanged(rw, &cur); err != nil {
					return err
				}
			}
			if err := writeTightJPEG(rw, uint16(actual.x), uint16(actual.y), uint16(actual.w), uint16(actual.h), jpg); err != nil {
				return err
			}
		case 4: // KeyEvent: down + 2 pad + keysym u32
			var ev [7]byte
			if pre != nil {
				copy(ev[:], pre[:7])
			} else if _, err := io.ReadFull(rw, ev[:]); err != nil {
				return err
			}
			if vk, ok := keysymToVK(binary.BigEndian.Uint32(ev[3:7])); ok {
				key(vk, ev[0] == 0)
			}
		case 5: // PointerEvent: mask + x u16 + y u16 → 0..65535 정규화
			var ev [5]byte
			if pre != nil {
				copy(ev[:], pre[:5])
			} else if _, err := io.ReadFull(rw, ev[:]); err != nil {
				return err
			}
			bx := uint16(uint32(binary.BigEndian.Uint16(ev[1:3])) * 65535 / uint32(max(w-1, 1)))
			by := uint16(uint32(binary.BigEndian.Uint16(ev[3:5])) * 65535 / uint32(max(h-1, 1)))
			handlePointer(ev[0], bx, by, &last)
		case 6: // ClientCutText: 3 pad + len u32 + data
			if pre != nil {
				continue
			}
			var hdr [7]byte
			if _, err := io.ReadFull(rw, hdr[:]); err != nil {
				return err
			}
			if err := skipN(rw, int(binary.BigEndian.Uint32(hdr[3:7]))); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown client message %d", typ)
		}
	}
}

func skipN(r io.Reader, n int) error {
	if n <= 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

// rfbHandshake: 버전 → 보안(None) → SecurityResult → ServerInit.
// 픽셀 포맷: 32bpp/24depth, 리틀엔디안, true-colour, RGB max 255 shift 16/8/0.
func rfbHandshake(rw io.ReadWriter, w, h uint16, name string) error {
	if _, err := io.WriteString(rw, rfbVersion); err != nil {
		return err
	}
	ver := make([]byte, 12)
	if _, err := io.ReadFull(rw, ver); err != nil {
		return err
	}
	if _, err := rw.Write([]byte{1, 1}); err != nil { // count, None
		return err
	}
	var sel [1]byte
	if _, err := io.ReadFull(rw, sel[:]); err != nil {
		return err
	}
	if sel[0] != 1 {
		return fmt.Errorf("unsupported security type %d", sel[0])
	}
	if _, err := rw.Write([]byte{0, 0, 0, 0}); err != nil { // SecurityResult OK
		return err
	}
	var ci [1]byte
	if _, err := io.ReadFull(rw, ci[:]); err != nil {
		return err
	}
	var si [24]byte
	binary.BigEndian.PutUint16(si[0:2], w)
	binary.BigEndian.PutUint16(si[2:4], h)
	si[4] = 32 // bits-per-pixel
	si[5] = 24 // depth
	si[6] = 0  // big-endian flag
	si[7] = 1  // true-colour flag
	binary.BigEndian.PutUint16(si[8:10], 255)
	binary.BigEndian.PutUint16(si[10:12], 255)
	binary.BigEndian.PutUint16(si[12:14], 255)
	si[14] = 16 // red shift
	si[15] = 8  // green shift
	si[16] = 0  // blue shift
	binary.BigEndian.PutUint32(si[20:24], uint32(len(name)))
	if _, err := rw.Write(si[:]); err != nil {
		return err
	}
	_, err := io.WriteString(rw, name)
	return err
}

// writeTightJPEG: FramebufferUpdate 1개 rect, Tight(7) JPEG, stream 0.
// JPEG 길이는 Tight compact length(1~3바이트, 상위 비트 연쇄)로 인코딩한다.
func writeTightJPEG(w io.Writer, x, y, width, height uint16, jpg []byte) error {
	n := len(jpg)
	if n > 0x3FFFFF { // compact length 최대치(4194303)
		return fmt.Errorf("jpeg too large for tight: %d", n)
	}
	var l [3]byte
	ln := 1
	switch {
	case n <= 0x7F:
		l[0] = byte(n)
	case n <= 0x3FFF:
		ln = 2
		l[0] = byte(n&0x7F) | 0x80
		l[1] = byte(n >> 7)
	default:
		ln = 3
		l[0] = byte(n&0x7F) | 0x80
		l[1] = byte((n>>7)&0x7F) | 0x80
		l[2] = byte(n >> 14)
	}
	buf := make([]byte, 17+ln+n)
	binary.BigEndian.PutUint16(buf[0:2], 0) // FramebufferUpdate
	binary.BigEndian.PutUint16(buf[2:4], 1) // rect 수
	binary.BigEndian.PutUint16(buf[4:6], x)
	binary.BigEndian.PutUint16(buf[6:8], y)
	binary.BigEndian.PutUint16(buf[8:10], width)
	binary.BigEndian.PutUint16(buf[10:12], height)
	binary.BigEndian.PutUint32(buf[12:16], encTight)
	buf[16] = 0x90 // JPEG + stream 0
	copy(buf[17:], l[:ln])
	copy(buf[17+ln:], jpg)
	_, err := w.Write(buf)
	return err
}

var keysymVK = map[uint32]uint16{
	0xFF08: 0x08, // BackSpace
	0xFF09: 0x09, // Tab
	0xFF0D: 0x0D, // Return
	0xFF14: 0x91, // Scroll_Lock
	0xFF1B: 0x1B, // Escape
	0xFF31: 0x15, // Hangul
	0xFF34: 0x19, // Hangul_Hanja
	0xFF50: 0x24, // Home
	0xFF51: 0x25, // Left
	0xFF52: 0x26, // Up
	0xFF53: 0x27, // Right
	0xFF54: 0x28, // Down
	0xFF55: 0x21, // Prior (PageUp)
	0xFF56: 0x22, // Next (PageDown)
	0xFF57: 0x23, // End
	0xFF63: 0x2D, // Insert
	0xFF7F: 0x90, // Num_Lock
	0xFFE1: 0xA0, // Shift_L
	0xFFE2: 0xA1, // Shift_R
	0xFFE3: 0xA2, // Control_L
	0xFFE4: 0xA3, // Control_R
	0xFFE5: 0x14, // Caps_Lock
	0xFFE9: 0xA4, // Alt_L
	0xFFEA: 0xA5, // Alt_R
	0xFFEB: 0x5B, // Super_L
	0xFFEC: 0x5C, // Super_R
	0xFFFF: 0x2E, // Delete
}

// keysymToVK: 제어/화살표/수정키 테이블, F1-F12, 영숫자 직접, 그 외 ASCII는 VkKeyScanW
func keysymToVK(ks uint32) (uint16, bool) {
	if vk, ok := keysymVK[ks]; ok {
		return vk, true
	}
	if ks >= 0xFFBE && ks <= 0xFFC9 { // F1-F12
		return 0x70 + uint16(ks-0xFFBE), true
	}
	if ks < 0x80 {
		c := byte(ks)
		switch {
		case c == ' ':
			return 0x20, true
		case c >= 'a' && c <= 'z':
			return uint16(c - 32), true
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			return uint16(c), true
		case c >= 0x20 && c < 0x7F:
			r, _, _ := vkKeyScan.Call(uintptr(c))
			vk := uint16(r)
			if vk == 0xFFFF { // VkKeyScanW 실패
				return 0, false
			}
			return vk & 0xFF, true // 상위 바이트 = shift 상태
		}
	}
	return 0, false
}

// handlePointer: 좌버튼 bit0 엣지에 down/up, 이동은 매번 전송
func handlePointer(mask byte, bx, by uint16, last *byte) {
	switch {
	case mask&1 != 0 && *last&1 == 0:
		mouse(int32(bx), int32(by), meAbs|meMove|meLeftDown, 0)
	case mask&1 == 0 && *last&1 != 0:
		mouse(int32(bx), int32(by), meAbs|meMove|meLeftUp, 0)
	default:
		mouse(int32(bx), int32(by), meAbs|meMove, 0)
	}
	*last = mask
}
