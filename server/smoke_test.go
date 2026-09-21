package main

import (
	"context"
	"encoding/json"
	"testing"

	"rhkwp/protocol"
)

// TestBootstrapAndRelay: H3 등록 후 서버→클라이언트 req 릴레이가 제어 스트림으로 도착한다.
func TestBootstrapAndRelay(t *testing.T) {
	s, pc := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // 초기 machines
		t.Fatal(err)
	}
	_, sid, ciph, b := fakeH3(t, s, pc)
	// 등록으로 인한 machines 푸시 소비
	if out := readWSOut(t, ws, "machines"); len(out.MS) != 1 || out.MS[0]["host"] != "FAKE" {
		t.Fatalf("machines %+v", out)
	}
	// 서버 → 클라이언트 req 릴레이
	a, _ := json.Marshal(map[string]any{"cmd": protocol.CmdSysinfo, "args": map[string]any{}})
	if err := s.toClient(sid, &protocol.Msg{T: protocol.TReq, ID: "aa", A: a}); err != nil {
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
