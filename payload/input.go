package main

import (
	"encoding/binary"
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

// INPUT 구조체 레이아웃(amd64): type u16 + pad u16 + union(28B+)
type inputU struct {
	Ty, Pad uint16
	U       [48]byte
}

func send(i *inputU) { sendInput.Call(1, uintptr(unsafe.Pointer(i)), 0) }

func mouse(dx, dy int32, flags, data uint32) {
	var u [48]byte
	binary.LittleEndian.PutUint32(u[0:], uint32(dx))
	binary.LittleEndian.PutUint32(u[4:], uint32(dy))
	binary.LittleEndian.PutUint32(u[8:], flags)
	binary.LittleEndian.PutUint32(u[12:], data)
	send(&inputU{Ty: 0, U: u}) // INPUT_MOUSE
}

func key(vk uint16, up bool) {
	var u [48]byte
	binary.LittleEndian.PutUint16(u[0:], vk)
	if up {
		binary.LittleEndian.PutUint32(u[4:], keKeyUp)
	}
	send(&inputU{Ty: 1, U: u}) // INPUT_KEYBOARD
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
