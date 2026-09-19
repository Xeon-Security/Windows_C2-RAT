package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// 빌드 시 하드코딩되는 기본키 (클라이언트/서버 공유)
const BaseKeyHex = "4b9c2f7a1e8d4360b5f19c7e2a6d084c93b7e51f28a6c4d07b39e81f5a2c6d4b"

type Cipher struct{ g cipher.AEAD }

func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("key len %d", len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Cipher{g: g}, nil
}

func BaseKey() (*Cipher, error) {
	k, err := hex.DecodeString(BaseKeyHex)
	if err != nil {
		return nil, err
	}
	return NewCipher(k)
}

// Seal: nonce(12) || ciphertext+tag
func (c *Cipher) Seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := c.g.Seal(nil, nonce, plain, nil)
	out := make([]byte, 0, 12+len(ct))
	out = append(out, nonce...)
	return append(out, ct...), nil
}

func (c *Cipher) Open(data []byte) ([]byte, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("packet too short: %d", len(data))
	}
	return c.g.Open(nil, data[:12], data[12:], nil)
}
