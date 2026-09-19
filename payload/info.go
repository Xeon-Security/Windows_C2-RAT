package main

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	user32dll = syscall.NewLazyDLL("user32.dll")
	kernel32  = syscall.NewLazyDLL("kernel32.dll")
	ntdll     = syscall.NewLazyDLL("ntdll.dll")
	gdi32dll  = syscall.NewLazyDLL("gdi32.dll")
	advapi32  = syscall.NewLazyDLL("advapi32.dll")
	closeHnd  = kernel32.NewProc("CloseHandle")
)

func hostname() string {
	n := uint32(256)
	b := make([]uint16, n)
	if err := syscall.GetComputerName(&b[0], &n); err != nil {
		return "unknown"
	}
	return syscall.UTF16ToString(b[:n])
}

func currentUser() string {
	n := uint32(256)
	b := make([]uint16, n)
	advapi32.NewProc("GetUserNameW").Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
	return syscall.UTF16ToString(b[:n])
}

func osver() string {
	var v struct {
		Os, Major, Minor, Build, Platform uint32
		Csd                               [128]uint16
	}
	v.Os = uint32(unsafe.Sizeof(v))
	r, _, _ := ntdll.NewProc("RtlGetVersion").Call(uintptr(unsafe.Pointer(&v)))
	if r != 0 {
		return ""
	}
	return fmt.Sprintf("Windows %d.%d.%d", v.Major, v.Minor, v.Build)
}

var ipRE = regexp.MustCompile(`(?:192\.168\.|10\.\d{1,3}\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)\d{1,3}\.\d{1,3}`)

// ponytail: ipconfig 파싱. NIC 다중/IPv6 정밀 처리가 필요해지면 iphlpapi로 교체.
func privIP() string {
	out, err := exec.Command("cmd", "/c", "ipconfig").Output()
	if err != nil {
		return ""
	}
	return ipRE.FindString(string(out))
}

func cmdSysinfo(args map[string]any) (bool, any) {
	return true, map[string]any{
		"host": hostname(),
		"user": currentUser(),
		"os":   osver(),
		"ip":   privIP(),
		"pid":  os.Getpid(),
		"arch": runtime.GOARCH,
	}
}

type procEnt struct {
	Size, Cpage, Tids      uint32
	HeapID                 uintptr
	ModuleID               uint32
	Nthr, PPid, Pri, SzBin uint32
	Name                   [260]uint16
}

func cmdProcs(args map[string]any) (bool, any) {
	snap, _, _ := kernel32.NewProc("CreateToolhelp32Snapshot").Call(2, 0) // TH32CS_SNAPPROCESS
	if snap == 0 || snap == ^uintptr(0) {                                 // 0 or INVALID_HANDLE_VALUE
		return false, nil
	}
	defer closeHnd.Call(snap)
	var e procEnt
	e.Size = uint32(unsafe.Sizeof(e))
	out := []any{}
	r, _, _ := kernel32.NewProc("Process32FirstW").Call(snap, uintptr(unsafe.Pointer(&e)))
	for r != 0 {
		out = append(out, map[string]any{
			"n":    syscall.UTF16ToString(e.Name[:]),
			"t":    e.Nthr,
			"ppid": e.PPid,
		})
		r, _, _ = kernel32.NewProc("Process32NextW").Call(snap, uintptr(unsafe.Pointer(&e)))
	}
	return true, out
}
