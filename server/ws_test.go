package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

func TestWSRelay(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, err := newServer(uc, base)
	if err != nil {
		t.Fatal(err)
	}
	go s.loop()
	c, sc, sid := fakeClient(t, s, uc)
	ts := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(ts.URL, "http://", "ws://", 1)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	// 1) machines 푸시
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out wsOut
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.T != "machines" || len(out.MS) != 1 || out.MS[0]["host"] != "FAKE" {
		t.Fatalf("machines %+v", out)
	}
	// 2) 브라우저 req → DNS 터널로 클라이언트에 도착
	if err := ws.Write(ctx, websocket.MessageText,
		[]byte(fmt.Sprintf(`{"sid":"%s","t":"req","id":"q1","cmd":"sysinfo","args":{}}`, sidHex(sid)))); err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := c.ReadFromUDP(pkt)
	if err != nil {
		t.Fatal(err)
	}
	h, frag, err := protocol.FragParse(pkt[:n])
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := protocol.NewDefrag().Feed(h, frag)
	if !ok {
		t.Fatal("incomplete")
	}
	dec, err := sc.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	var gm protocol.Msg
	if err := gm.Decode(dec); err != nil {
		t.Fatal(err)
	}
	if gm.Cmd() != protocol.CmdSysinfo {
		t.Fatalf("cmd %q", gm.Cmd())
	}
}

func TestWSBigMessageSurvives(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, err := newServer(uc, base)
	if err != nil {
		t.Fatal(err)
	}
	go s.loop()
	ts := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(ts.URL, "http://", "ws://", 1)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	if _, _, err := ws.Read(ctx); err != nil { // machines push
		t.Fatal(err)
	}
	big := strings.Repeat("QUJD", 16384) // ~64KiB: nhooyr 기본 32KiB 초과
	if err := ws.Write(ctx, websocket.MessageText,
		[]byte(`{"sid":"00ff","t":"req","id":"big","cmd":"wall","args":{"jpg":"`+big+`"}}`)); err != nil {
		t.Fatal(err)
	}
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatalf("big message closed conn: %v", err)
	}
	var out struct {
		T  string `json:"t"`
		ID string `json:"id"`
		OK *bool  `json:"ok"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.T != "res" || out.ID != "big" || out.OK == nil || *out.OK {
		t.Fatalf("want res ok=false, got %s", string(b))
	}
}

func TestWSErrorReply(t *testing.T) {
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, err := newServer(uc, base)
	if err != nil {
		t.Fatal(err)
	}
	go s.loop()
	ts := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(ts.URL, "http://", "ws://", 1)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	if _, _, err := ws.Read(ctx); err != nil { // machines push
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText,
		[]byte(`{"sid":"00ff","t":"req","id":"e1","cmd":"sysinfo","args":{}}`)); err != nil {
		t.Fatal(err)
	}
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		T  string          `json:"t"`
		ID string          `json:"id"`
		OK *bool           `json:"ok"`
		D  json.RawMessage `json:"d"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.T != "res" || out.ID != "e1" || out.OK == nil || *out.OK {
		t.Fatalf("want res ok=false with err, got %s", string(b))
	}
	if !strings.Contains(string(out.D), "err") {
		t.Fatalf("want err detail, got %s", string(out.D))
	}
}
