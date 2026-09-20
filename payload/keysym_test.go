package main

import "testing"

func TestKeysymToVK(t *testing.T) {
	cases := []struct {
		ks   uint32
		want uint16
		ok   bool
	}{
		{0xFF0D, 0x0D, true}, // Return
		{0xFF1B, 0x1B, true}, // Escape
		{0xFF52, 0x26, true}, // Up
		{0xFF31, 0x15, true}, // Hangul
		{'a', 0x41, true},
		{'Z', 0x5A, true},
		{'7', 0x37, true},
		{' ', 0x20, true},
		{'.', 0xBE, true}, // VK_OEM_PERIOD (VkKeyScanW)
		{0x01000000, 0, false},
	}
	for _, c := range cases {
		vk, ok := keysymToVK(c.ks)
		if ok != c.ok || (ok && vk != c.want) {
			t.Errorf("keysymToVK(%#x) = %#x,%v want %#x,%v", c.ks, vk, ok, c.want, c.ok)
		}
	}
}
