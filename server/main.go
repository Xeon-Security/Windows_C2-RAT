package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"

	"github.com/quic-go/quic-go/http3"

	"rhkwp/protocol"
)

func main() {
	udpPort := flag.Int("udp", 53, "DNS 터널 포트")
	httpPort := flag.Int("http", 8080, "웹 UI 포트")
	h3Addr := flag.String("h3", ":443", "HTTP/3(QUIC) 수신 주소")
	tlsAddr := flag.String("tls", ":443", "decoy 사이트 TCP 주소 (0이면 비활성)")
	front := flag.String("front", "", "프런트 도메인 (기본: 서버 IP 기반 sslip.io)")
	certFile := flag.String("cert", "", "TLS 인증서 파일 (선택)")
	keyFile := flag.String("key", "", "TLS 키 파일 (선택)")
	flag.Parse()

	base, err := protocol.BaseKey()
	if err != nil {
		log.Fatal(err)
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{Port: *udpPort})
	if err != nil {
		log.Fatal(err)
	}
	s, err := newServer(uc, base)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		if err := s.loop(); err != nil {
			log.Fatalf("udp loop: %v", err)
		}
	}()
	go s.reaper()

	// 프런트 도메인 (빈 값이면 첫 비루프백 IP 기반 sslip.io 유도)
	frontName := *front
	if frontName == "" {
		frontName = frontDefault()
	}

	// 인증서: -cert/-key 우선, 없으면 프런트 SAN 자체 서명 (스펙 §8.1)
	var cert tls.Certificate
	if *certFile != "" && *keyFile != "" {
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
	} else {
		cert, err = selfSignedCert(frontName)
	}
	if err != nil {
		log.Fatal(err)
	}

	// HTTP/3 수신: net.ListenUDP로 직접 열고 Serve에 전달 (테스트에서 임의 포트 사용 가능)
	ua, err := net.ResolveUDPAddr("udp4", *h3Addr)
	if err != nil {
		log.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", ua)
	if err != nil {
		log.Fatal(err)
	}
	h3s := newH3Server(s.h3Handler(), cert, s.mask)
	go func() {
		if err := h3s.Serve(pc); err != nil {
			log.Fatalf("h3 serve: %v", err)
		}
	}()

	// TCP 미러: 같은 cert로 decoy를 서빙하고 Alt-Svc를 붙인다 (0이면 비활성)
	if *tlsAddr != "0" {
		go serveTLSMirror(s.h3Handler(), cert, h3s, *tlsAddr)
	}

	log.Printf("dns :%d / h3 %s / tls %s / web :%d", *udpPort, *h3Addr, *tlsAddr, *httpPort)
	s.serveHTTP(*httpPort)
}

// serveTLSMirror: TCP에서 같은 cert로 decoy를 서빙하고 모든 응답에 Alt-Svc를 붙인다 (스펙 §8.1).
func serveTLSMirror(h http.Handler, cert tls.Certificate, h3s *http3.Server, addr string) {
	srv := &http.Server{
		Addr:      addr,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = h3s.SetQUICHeaders(w.Header()) // Alt-Svc: h3=":<port>"; ma=2592000
			h.ServeHTTP(w, r)
		}),
	}
	log.Printf("tls mirror listening on %s", addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatalf("tls mirror: %v", err)
	}
}
