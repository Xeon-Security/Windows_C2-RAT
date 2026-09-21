package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

func TestWSRelay(t *testing.T) {
	s, pc := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // 초기 machines(빈 목록)
		t.Fatal(err)
	}
	_, sid, ciph, b := fakeH3(t, s, pc)
	// 등록으로 인한 machines 푸시 소비
	if out := readWSOut(t, ws, "machines"); len(out.MS) != 1 || out.MS[0]["host"] != "FAKE" {
		t.Fatalf("machines %+v", out)
	}
	// 브라우저 req → 제어 스트림으로 클라이언트에 도착
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ws.Write(ctx, websocket.MessageText,
		[]byte(fmt.Sprintf(`{"sid":"%s","t":"req","id":"q1","cmd":"sysinfo","args":{}}`, sidHex(sid)))); err != nil {
		t.Fatal(err)
	}
	m, err := protocol.ReadMsg(b, ciph)
	if err != nil {
		t.Fatal(err)
	}
	if m.Cmd() != protocol.CmdSysinfo {
		t.Fatalf("cmd %q", m.Cmd())
	}
}

func TestWSBigMessageSurvives(t *testing.T) {
	s, _ := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // machines push
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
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
	s, _ := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // machines push
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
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
