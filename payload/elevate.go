package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tokenQuery     = 0x0008
	tokenElevation = 20
)

// isElevated: 현재 프로세스가 관리자 토큰으로 실행 중인지
func isElevated() bool {
	cur, _, _ := kernel32.NewProc("GetCurrentProcess").Call()
	var tok uintptr
	r, _, _ := advapi32.NewProc("OpenProcessToken").Call(cur, tokenQuery, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return false
	}
	defer closeHnd.Call(tok)
	var elevated, ret uint32
	r, _, _ = advapi32.NewProc("GetTokenInformation").Call(
		tok, tokenElevation, uintptr(unsafe.Pointer(&elevated)), 4, uintptr(unsafe.Pointer(&ret)))
	return r != 0 && elevated != 0
}

// needsElevation: 재실행 루프 방지(-elevated 마커) 포함
func needsElevation(elevated, retried bool) bool { return !elevated && !retried }

func quoteArgs(args []string) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		b.WriteString(strings.ReplaceAll(a, `"`, `\"`))
		b.WriteByte('"')
	}
	return b.String()
}

// elevate: ShellExecuteW "runas"로 자기 자신을 관리자 권한으로 재실행.
// 관리자 계정 + UAC 활성 상태면 UAC 동의 프롬프트가 뜬다(우회 불가).
func elevate() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(quoteArgs(append(os.Args[1:], "-elevated")))
	r, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		0, 0 /* SW_HIDE */)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW runas failed: %d", r)
	}
	return nil
}