package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/jpeg"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	regOpen   = advapi32.NewProc("RegOpenKeyExW")
	regGet    = advapi32.NewProc("RegGetValueW")
	regSet    = advapi32.NewProc("RegSetValueExW")
	regClose  = advapi32.NewProc("RegCloseKey")
	openSCM   = advapi32.NewProc("OpenSCManagerW")
	openSvc   = advapi32.NewProc("OpenServiceW")
	ctlSvc    = advapi32.NewProc("ControlService")
	querySvc  = advapi32.NewProc("QueryServiceStatus")
	startSvc  = advapi32.NewProc("StartServiceW")
	enumSvc   = advapi32.NewProc("EnumServicesStatusExW")
	setCmpNam = kernel32.NewProc("SetComputerNameExW")
	sysParams = user32dll.NewProc("SystemParametersInfoW")
)

func cmdWall(args map[string]any) (bool, any) {
	j, ok := args["jpg"].(string)
	if !ok {
		return false, nil
	}
	raw, err := base64.StdEncoding.DecodeString(j)
	if err != nil {
		return false, nil
	}
	img, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		return false, nil
	}
	p := filepath.Join(os.TempDir(), "rhkw.bmp")
	if err := os.WriteFile(p, bmpEncode(img), 0o644); err != nil {
		return false, nil
	}
	r, _, _ := sysParams.Call(0x0014, 0, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(p))), 0x03) // SPI_SETDESKWALLPAPER
	os.Remove(p)
	return r != 0, nil
}

// bmpEncode: image/bmp이 Go 1.26 std에서 제거되어 24bpp bottom-up BMP를 직접 인코딩
func bmpEncode(img image.Image) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	row := (w*3 + 3) &^ 3
	out := make([]byte, 54+row*h)
	out[0], out[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(out[2:], uint32(len(out)))
	binary.LittleEndian.PutUint32(out[10:], 54)
	binary.LittleEndian.PutUint32(out[14:], 40)
	binary.LittleEndian.PutUint32(out[18:], uint32(w))
	binary.LittleEndian.PutUint32(out[22:], uint32(h))
	binary.LittleEndian.PutUint16(out[26:], 1)
	binary.LittleEndian.PutUint16(out[28:], 24)
	binary.LittleEndian.PutUint32(out[34:], uint32(row*h))
	for y := 0; y < h; y++ {
		d := out[54+y*row:]
		for x := 0; x < w; x++ {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+h-1-y).RGBA()
			d[x*3], d[x*3+1], d[x*3+2] = byte(bl>>8), byte(g>>8), byte(r>>8)
		}
	}
	return out
}

func cmdHost(args map[string]any) (bool, any) {
	n, ok := args["n"].(string)
	if !ok || n == "" {
		return false, nil
	}
	r, _, e := setCmpNam.Call(5, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(n)))) // ComputerNamePhysicalDnsHostname
	if r == 0 {
		return false, map[string]string{"err": e.Error()}
	}
	return true, map[string]bool{"restart": true}
}

var regRoots = map[string]uintptr{
	"HKCR": 0x80000000, "HKCU": 0x80000001, "HKLM": 0x80000002,
	"HKU": 0x80000003, "HKCC": 0x80000005,
}

func openReg(p string, sam uint32) (uintptr, error) {
	root, sub, ok := strings.Cut(p, "\\")
	if !ok {
		return 0, fmt.Errorf("bad path %q", p)
	}
	h, ok := regRoots[strings.ToUpper(root)]
	if !ok {
		return 0, fmt.Errorf("bad root %q", root)
	}
	var k uintptr
	r, _, _ := regOpen.Call(h, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(sub))), 0, uintptr(sam), uintptr(unsafe.Pointer(&k)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return k, nil
}

func cmdRegRead(args map[string]any) (bool, any) {
	p, _ := args["p"].(string)
	name, _ := args["name"].(string)
	t := uint32(1)
	if v, ok := args["t"].(float64); ok {
		t = uint32(v)
	}
	k, err := openReg(p, 0x20019) // KEY_READ
	if err != nil {
		return false, map[string]string{"err": err.Error()}
	}
	defer regClose.Call(k)
	var typ, sz uint32
	np := syscall.StringToUTF16Ptr(name)
	const rrfAny = 0xFFFF // RRF_RT_ANY: 0이면 ERROR_INVALID_PARAMETER
	if t == 4 { // REG_DWORD
		var v uint32
		sz = 4
		r, _, _ := regGet.Call(k, 0, uintptr(unsafe.Pointer(np)), rrfAny, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&sz)))
		if r != 0 {
			return false, map[string]string{"err": syscall.Errno(r).Error()}
		}
		return true, map[string]any{"v": int(v), "t": int(typ)}
	}
	r, _, _ := regGet.Call(k, 0, uintptr(unsafe.Pointer(np)), rrfAny, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return false, map[string]string{"err": syscall.Errno(r).Error()}
	}
	if sz == 0 || sz > 1<<20 {
		return false, map[string]string{"err": "bad value size"}
	}
	buf := make([]byte, sz)
	r, _, _ = regGet.Call(k, 0, uintptr(unsafe.Pointer(np)), rrfAny, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return false, map[string]string{"err": syscall.Errno(r).Error()}
	}
	return true, map[string]any{"v": syscall.UTF16ToString(bytesToU16(buf)), "t": int(typ)}
}

func bytesToU16(b []byte) []uint16 {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return u
}

func cmdRegWrite(args map[string]any) (bool, any) {
	p, _ := args["p"].(string)
	name, _ := args["name"].(string)
	d, ok := args["d"].(string)
	if !ok {
		return false, nil
	}
	t := uint32(1)
	if v, ok := args["t"].(float64); ok {
		t = uint32(v)
	}
	k, err := openReg(p, 0x0002) // KEY_SET_VALUE
	if err != nil {
		return false, map[string]string{"err": err.Error()}
	}
	defer regClose.Call(k)
	np := syscall.StringToUTF16Ptr(name)
	if t == 4 { // REG_DWORD
		v, err := strconv.ParseUint(strings.TrimSpace(d), 10, 32)
		if err != nil {
			return false, map[string]string{"err": err.Error()}
		}
		dw := uint32(v)
		r, _, _ := regSet.Call(k, uintptr(unsafe.Pointer(np)), 0, 4, uintptr(unsafe.Pointer(&dw)), 4)
		if r != 0 {
			return false, map[string]string{"err": syscall.Errno(r).Error()}
		}
		return true, nil
	}
	data := syscall.StringToUTF16(d)
	r, _, _ := regSet.Call(k, uintptr(unsafe.Pointer(np)), 0, 1, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)*2))
	if r != 0 {
		return false, map[string]string{"err": syscall.Errno(r).Error()}
	}
	return true, nil
}

// SERVICE_STATUS: 7 DWORDs
type svcStatus struct {
	Type, State, Accepted, Werr, Exit, Cp, Hint uint32
}

// ENUM_SERVICE_STATUS_PROCESSW (amd64): 이름 포인터 2개(16B) + SERVICE_STATUS_PROCESS 9 DWORD(36B) → stride 56
type svcEntry struct {
	Name, Display *uint16
	svcStatus
	PID, Flags uint32
}

var svcStateName = map[uint32]string{
	1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING",
	5: "CONTINUE_PENDING", 6: "PAUSE_PENDING", 7: "PAUSED",
}

func cmdSvcs(args map[string]any) (bool, any) {
	scm, _, e := openSCM.Call(0, 0, 0x0005) // SC_MANAGER_CONNECT|SC_MANAGER_ENUMERATE_SERVICE
	if scm == 0 {
		return false, map[string]string{"err": e.Error()}
	}
	defer closeHnd.Call(scm)
	var need, ret, rh uint32
	enumSvc.Call(scm, 0, 0x3F, 0x3, 0, 0, // SERVICE_TYPE_ALL, SERVICE_STATE_ALL
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&ret)), uintptr(unsafe.Pointer(&rh)), 0)
	if need == 0 || need > 1<<24 {
		return false, nil
	}
	buf := make([]byte, need)
	var rh2 uint32
	r, _, e := enumSvc.Call(scm, 0, 0x3F, 0x3,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&ret)), uintptr(unsafe.Pointer(&rh2)), 0)
	if r == 0 {
		return false, map[string]string{"err": e.Error()}
	}
	ents := unsafe.Slice((*svcEntry)(unsafe.Pointer(&buf[0])), int(ret))
	end := uintptr(unsafe.Pointer(&buf[0])) + uintptr(len(buf))
	out := make([]any, 0, int(ret))
	for i := range ents {
		sn := svcStateName[ents[i].State]
		if sn == "" {
			sn = fmt.Sprintf("state%d", ents[i].State)
		}
		out = append(out, map[string]any{"n": utf16p(ents[i].Name, end), "s": sn, "p": int(ents[i].PID)})
	}
	return true, out
}

// utf16p: 버퍼 끝(end) 경계 내 NUL 종료 UTF-16 문자열
func utf16p(p *uint16, end uintptr) string {
	if p == nil {
		return ""
	}
	start := uintptr(unsafe.Pointer(p))
	if start >= end {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice(p, (end-start)/2))
}

func cmdSvcCtl(args map[string]any) (bool, any) {
	n, _ := args["n"].(string)
	a, _ := args["a"].(string)
	scm, _, e := openSCM.Call(0, 0, 0xF003F)
	if scm == 0 {
		return false, map[string]string{"err": e.Error()}
	}
	defer closeHnd.Call(scm)
	var nm [257]uint16
	copy(nm[:], syscall.StringToUTF16(n))
	svc, _, e := openSvc.Call(scm, uintptr(unsafe.Pointer(&nm[0])), 0xF01FF) // SERVICE_ALL_ACCESS
	if svc == 0 {
		return false, map[string]string{"err": e.Error()}
	}
	defer closeHnd.Call(svc)
	var ss svcStatus
	switch a {
	case "start":
		if r, _, e := startSvc.Call(svc, 0, 0); r == 0 {
			return false, map[string]string{"err": e.Error()}
		}
	case "stop":
		if r, _, e := ctlSvc.Call(svc, 1, uintptr(unsafe.Pointer(&ss))); r == 0 { // SERVICE_CONTROL_STOP
			return false, map[string]string{"err": e.Error()}
		}
	case "restart":
		if r, _, e := ctlSvc.Call(svc, 1, uintptr(unsafe.Pointer(&ss))); r == 0 && e != syscall.Errno(1062) { // ERROR_SERVICE_NOT_ACTIVE
			return false, map[string]string{"err": e.Error()}
		}
		// ponytail: 최대 10초 고정 대기. WaitHint가 더 긴 서비스는 시작 실패로 반환.
		for i := 0; i < 40; i++ {
			var q svcStatus
			if r, _, _ := querySvc.Call(svc, uintptr(unsafe.Pointer(&q))); r == 0 || q.State == 1 { // SERVICE_STOPPED
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if r, _, e := startSvc.Call(svc, 0, 0); r == 0 {
			return false, map[string]string{"err": e.Error()}
		}
	default:
		return false, map[string]string{"err": "bad action"}
	}
	return true, nil
}
