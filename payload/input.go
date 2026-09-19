package main

import (
	"encoding/binary"
	"log"
	"unsafe"

	"rhkwp/protocol"
)

var sendInput = user32dll.NewProc("SendInput")

const (
	meLeftDown = 0x0002
	meLeftUp   = 0x0004
	meWheel    = 0x0800
	meAbs      = 0x8000
	meMove     = 0x0001
	keKeyUp    = 0x0002
)

// INPUT (amd64): type u32 @0, pad @4, union @8; sizeof(INPUT) = 40
type inputU struct {
	Ty  uint32
	Pad uint32
	U   [32]byte
}

func send(i *inputU) {
	r, _, _ := sendInput.Call(1, uintptr(unsafe.Pointer(i)), 40) // cInputs, pInputs, cbSize
	if r != 1 {
		log.Printf("SendInput: %d", r)
	}
}

// MOUSEINPUT (amd64): dx@0 dy@4 mouseData@8 dwFlags@12 time@16 pad extra@24
func mouseUnion(dx, dy int32, data, flags uint32) [32]byte {
	var u [32]byte
	binary.LittleEndian.PutUint32(u[0:], uint32(dx))
	binary.LittleEndian.PutUint32(u[4:], uint32(dy))
	binary.LittleEndian.PutUint32(u[8:], data)
	binary.LittleEndian.PutUint32(u[12:], flags)
	return u
}

// KEYBDINPUT (amd64): vk@0 scan@2 flags@4 time@8 extra@16
func keyUnion(vk uint16, up bool) [32]byte {
	var u [32]byte
	binary.LittleEndian.PutUint16(u[0:], vk)
	if up {
		binary.LittleEndian.PutUint32(u[4:], keKeyUp)
	}
	return u
}

func mouse(dx, dy int32, flags, data uint32) {
	send(&inputU{Ty: 0, U: mouseUnion(dx, dy, data, flags)}) // INPUT_MOUSE
}

func key(vk uint16, up bool) {
	send(&inputU{Ty: 1, U: keyUnion(vk, up)}) // INPUT_KEYBOARD
}

func handleInput(m *protocol.Msg) {
	a := m.Flat()
	f := func(k string) float64 {
		if v, ok := a[k].(float64); ok {
			return v
		}
		return 0
	}
	switch a["k"] {
	case "key":
		key(uint16(f("vk")), f("up") == 1)
	case "mouse":
		wh := int32(f("wh"))
		switch dn := f("dn"); {
		case dn == 2:
			mouse(int32(f("bx")), int32(f("by")), meAbs|meMove|meLeftDown, 0)
		case dn == 1:
			mouse(int32(f("bx")), int32(f("by")), meAbs|meMove|meLeftUp, 0)
		case wh != 0:
			mouse(0, 0, meWheel, uint32(wh))
		default:
			mouse(int32(f("bx")), int32(f("by")), meAbs|meMove, 0)
		}
	}
}
