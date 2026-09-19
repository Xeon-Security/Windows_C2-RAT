package protocol

import (
	"bytes"
	"testing"
)

func TestCipherRoundtrip(t *testing.T) {
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("hello rnat")
	ct, err := c.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) < 12+16+len(plain) {
		t.Fatalf("short ct %d", len(ct))
	}
	out, err := c.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatal("mismatch")
	}
}

func TestCipherRejects(t *testing.T) {
	c, _ := NewCipher(make([]byte, 32))
	if _, err := c.Open([]byte{1, 2, 3}); err == nil {
		t.Fatal("want short-packet err")
	}
	if _, err := NewCipher(make([]byte, 16)); err == nil {
		t.Fatal("want key-len err")
	}
}
