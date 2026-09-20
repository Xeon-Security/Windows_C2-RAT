package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"time"

	"github.com/quic-go/quic-go"
)

// serveQUIC: 자체 서명 ECDSA 인증서로 QUIC 리스너를 열고 화면 프레임을 수신
func serveQUIC(s *server, addr string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rnat"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(8760 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := quic.ListenAddr(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"rnat/1"},
	}, nil)
	if err != nil {
		log.Fatalf("quic listen: %v", err)
	}
	log.Printf("quic listening on %s", addr)
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Printf("quic accept: %v", err)
			return
		}
		go handleQUIC(s, conn)
	}
}

func handleQUIC(s *server, conn *quic.Conn) {
	st, err := conn.AcceptStream(context.Background())
	if err != nil {
		return
	}
	defer st.Close()
	var hdr [6]byte // [sid u16][len u32]
	if _, err := io.ReadFull(st, hdr[:]); err != nil {
		return
	}
	ss := s.sess(binary.BigEndian.Uint16(hdr[0:2]))
	if ss == nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr[2:6])
	if n == 0 || n > 8<<20 {
		return
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(st, buf); err != nil {
		return
	}
	jpg, err := ss.cipher.Open(buf)
	if err != nil {
		return
	}
	for _, w := range s.wsl() {
		w.send(&wsOut{T: "frame", SID: sidHex(ss.sid), J: base64.StdEncoding.EncodeToString(jpg)})
	}
}
