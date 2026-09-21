package main

import (
	"flag"
	"log"
	"net"

	"rhkwp/protocol"
)

func main() {
	udpPort := flag.Int("udp", 53, "DNS 터널 포트")
	httpPort := flag.Int("http", 8080, "웹 UI 포트")
	quicAddr := flag.String("quic", ":443", "QUIC 수신 주소")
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
	go serveQUIC(s, *quicAddr)
	log.Printf("dns :%d / quic %s / web :%d", *udpPort, *quicAddr, *httpPort)
	s.serveHTTP(*httpPort)
}
