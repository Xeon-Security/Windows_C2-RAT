package main

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestInputLayout(t *testing.T) {
	if got := unsafe.Sizeof(inputU{}); got != 40 {
		t.Fatalf("INPUT size = %d, want 40", got)
	}
	if got := unsafe.Offsetof(inputU{}.U); got != 8 {
		t.Fatalf("union offset = %d, want 8", got)
	}
	m := mouseUnion(0x11223344, 0, 0xAABBCCDD, 0x55667788)
	if binary.LittleEndian.Uint32(m[0:]) != 0x11223344 {
		t.Fatal("dx offset")
	}
	if binary.LittleEndian.Uint32(m[8:]) != 0xAABBCCDD {
		t.Fatal("mouseData offset")
	}
	if binary.LittleEndian.Uint32(m[12:]) != 0x55667788 {
		t.Fatal("dwFlags offset")
	}
	k := keyUnion(0x41, true)
	if binary.LittleEndian.Uint16(k[0:]) != 0x41 || binary.LittleEndian.Uint32(k[4:]) != keKeyUp {
		t.Fatal("key offsets")
	}
}
