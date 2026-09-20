package protocol

import (
	"bytes"
	"testing"
	"time"
)

func TestHdrRoundtrip(t *testing.T) {
	h := TunHdr{Sid: 5, Seq: 99, Idx: 2, Tot: 3}
	p := FragBuild(0x1234, true, h, []byte{1, 2, 3})
	gh, frag, err := FragParse(p)
	if err != nil {
		t.Fatal(err)
	}
	if gh.Sid != 5 || gh.Seq != 99 || gh.Idx != 2 || gh.Tot != 3 {
		t.Fatalf("hdr %+v", gh)
	}
	if gh.PLen != 3 {
		t.Fatalf("plen %d", gh.PLen)
	}
	if !bytes.Equal(frag, []byte{1, 2, 3}) {
		t.Fatalf("frag %v", frag)
	}
}

func TestFragParseRejects(t *testing.T) {
	if _, _, err := FragParse([]byte{0, 1}); err == nil {
		t.Fatal("want short err")
	}
	p := FragBuild(1, true, TunHdr{Sid: 1, Tot: 1}, []byte{9})
	p[13] = '0' // 첫 QNAME 라벨 글자 변조 → magic 불일치
	if _, _, err := FragParse(p); err == nil {
		t.Fatal("want bad-magic err")
	}
	p = FragBuild(1, true, TunHdr{Sid: 1, Tot: 1}, []byte{9})
	p[13+int(p[12])] = 1 // root terminator 변조
	if _, _, err := FragParse(p); err == nil {
		t.Fatal("want bad-root err")
	}
}

func TestFragMultiStringRoundtrip(t *testing.T) {
	msg := make([]byte, 600)
	for i := range msg {
		msg[i] = byte(i)
	}
	p := FragBuild(7, false, TunHdr{Sid: 3, Tot: 1}, msg)
	_, frag, err := FragParse(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frag, msg) {
		t.Fatalf("payload mismatch len=%d", len(frag))
	}
}

func TestDefrag(t *testing.T) {
	msg := make([]byte, 2500) // 3 frags: 1024/1024/452
	for i := range msg {
		msg[i] = byte(i)
	}
	d := NewDefrag()
	var got []byte
	ok := false
	for _, o := range FragOffsets(len(msg)) {
		h := TunHdr{Sid: 7, Seq: o.Idx, Idx: o.Idx, Tot: o.Tot}
		if got, ok = d.Feed(h, msg[o.Start:o.Start+o.Len]); !ok {
			continue
		}
	}
	if !ok || !bytes.Equal(got, msg) {
		t.Fatal("reassemble failed")
	}
	// 1프래그먼트는 즉시 반환
	if out, ok := NewDefrag().Feed(TunHdr{Sid: 1, Tot: 1}, []byte{9}); !ok || out[0] != 9 {
		t.Fatal("single frag")
	}
}

func TestDefragRejectsHugeTot(t *testing.T) {
	if _, ok := NewDefrag().Feed(TunHdr{Sid: 3, Idx: 0, Tot: 65535}, []byte{1}); ok {
		t.Fatal("huge Tot must be rejected")
	}
}

func TestDefragTimeout(t *testing.T) {
	old := defragTO
	defragTO = time.Millisecond
	defer func() { defragTO = old }()
	d := NewDefrag()
	d.Feed(TunHdr{Sid: 9, Idx: 0, Tot: 2}, []byte{1})
	time.Sleep(3 * time.Millisecond)
	if _, ok := d.Feed(TunHdr{Sid: 9, Idx: 1, Tot: 2}, []byte{2}); ok {
		t.Fatal("timeout should reset")
	}
}

func TestDefragResetsOnStrayFrag0(t *testing.T) {
	d := NewDefrag()
	// 1조각(Idx 0) 유실 가정: Idx 1만 도착 → 부분 버퍼 잔존
	if _, ok := d.Feed(TunHdr{Sid: 4, Idx: 1, Tot: 2}, []byte{2}); ok {
		t.Fatal("partial must not complete")
	}
	// 다음 메시지의 Idx 0 도착 → 이전 잔여 버퍼 폐기 후 새 메시지로 조립
	if _, ok := d.Feed(TunHdr{Sid: 4, Idx: 0, Tot: 2}, []byte{1}); ok {
		t.Fatal("frag0 must not complete alone")
	}
	if out, ok := d.Feed(TunHdr{Sid: 4, Idx: 1, Tot: 2}, []byte{3}); !ok || !bytes.Equal(out, []byte{1, 3}) {
		t.Fatalf("self-heal failed: ok=%v out=%v", ok, out)
	}
}
