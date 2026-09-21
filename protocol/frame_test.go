package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	in := &Msg{T: TRes, ID: "aa", SID: "0001"}
	for i, pad := range []int{0, 1, 64, 896} {
		buf.Reset()
		if err := WriteMsg(&buf, c, in, pad); err != nil {
			t.Fatalf("pad %d: %v", pad, err)
		}
		// 프레이밍 길이 == 실제 남은 바이트
		if n := int(binary.BigEndian.Uint32(buf.Bytes()[:4])); n != buf.Len()-4 {
			t.Fatalf("pad %d: len prefix %d != %d", pad, n, buf.Len()-4)
		}
		// 패딩이 있으면 암호문이 더 길어야 한다
		_ = i
		out, err := ReadMsg(&buf, c)
		if err != nil {
			t.Fatalf("pad %d: %v", pad, err)
		}
		if out.T != in.T || out.ID != in.ID || out.SID != in.SID {
			t.Fatalf("pad %d: got %+v", pad, out)
		}
	}
}

func TestReadMsgRejectsBadLength(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	c, _ := NewCipher(key)
	for _, b := range [][]byte{
		{0, 0, 0},                // 4B 미만
		{0x7f, 0xff, 0xff, 0xff}, // 상한 초과
		{0, 0, 0, 8, 1, 2, 3},    // 본문 부족
	} {
		if _, err := ReadMsg(bytes.NewReader(b), c); err == nil {
			t.Fatalf("want error for %v", b)
		}
	}
	// 암호문이 깨진 경우
	var buf bytes.Buffer
	_ = WriteMsg(&buf, c, &Msg{T: TBeat}, 0)
	b := buf.Bytes()
	b[len(b)-1] ^= 0xff
	if _, err := ReadMsg(bytes.NewReader(b), c); err == nil {
		t.Fatal("want auth error")
	}
}

func TestPaddingIncreasesCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	c, _ := NewCipher(key)
	var a, b bytes.Buffer
	_ = WriteMsg(&a, c, &Msg{T: TBeat}, 0)
	_ = WriteMsg(&b, c, &Msg{T: TBeat}, 700)
	if b.Len() <= a.Len()+600 {
		t.Fatalf("padding not applied: %d vs %d", a.Len(), b.Len())
	}
}

// TestWriteMsgNegativePadClamped: 음수 패딩(-mask 오버라이드)이 make([]byte, ...) 패닉을
// 일으키지 않고 0으로 클램프되어야 한다 (리뷰 Finding 4).
func TestWriteMsgNegativePadClamped(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	c, _ := NewCipher(key)
	var buf bytes.Buffer
	if err := WriteMsg(&buf, c, &Msg{T: TBeat}, -64); err != nil {
		t.Fatalf("negative pad must not error: %v", err)
	}
	if _, err := ReadMsg(&buf, c); err != nil {
		t.Fatalf("roundtrip after negative pad: %v", err)
	}
}
