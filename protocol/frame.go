package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

const MaxFrameBytes = 8 << 20

// WriteMsg: [u32 len(CT)][CT], CT = AES-GCM([u32 jsonLen][json][pad])
// 패딩은 평문 뒤에 붙는 랜덤 바이트로, 메시지 크기 분포를 흐린다 (스펙 §6.3).
func WriteMsg(w io.Writer, c *Cipher, m *Msg, pad int) error {
	js, err := m.Encode()
	if err != nil {
		return err
	}
	if pad < 0 {
		pad = 0 // 음수 패딩(-mask 오버라이드)이 make([]byte, ...) 패닉을 막는다
	}
	pt := make([]byte, 4+len(js)+pad)
	binary.BigEndian.PutUint32(pt[:4], uint32(len(js)))
	copy(pt[4:], js)
	if pad > 0 {
		if _, err := rand.Read(pt[4+len(js):]); err != nil { // crypto/rand
			return err
		}
	}
	ct, err := c.Seal(pt)
	if err != nil {
		return err
	}
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(ct)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err = w.Write(ct)
	return err
}

// ReadMsg: 스트림에서 메시지 1개를 복호한다. 상한·길이 검증 포함.
func ReadMsg(r io.Reader, c *Cipher) (*Msg, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n <= 0 || n > MaxFrameBytes {
		return nil, fmt.Errorf("protocol: bad frame length %d", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	pt, err := c.Open(ct)
	if err != nil {
		return nil, err
	}
	if len(pt) < 4 {
		return nil, fmt.Errorf("protocol: short plaintext %d", len(pt))
	}
	jl := int(binary.BigEndian.Uint32(pt[:4]))
	if jl <= 0 || 4+jl > len(pt) {
		return nil, fmt.Errorf("protocol: bad json length %d", jl)
	}
	m := &Msg{}
	if err := m.Decode(pt[4 : 4+jl]); err != nil {
		return nil, err
	}
	return m, nil
}
