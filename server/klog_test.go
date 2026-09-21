package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"rhkwp/protocol"
)

func TestEvtWsBroadcast(t *testing.T) {
	s, pc := newTestServer(t)
	ws := dialWS(t, s)
	if _, _, err := ws.Read(context.Background()); err != nil { // 초기 machines
		t.Fatal(err)
	}
	_, sid, ciph, b := fakeH3(t, s, pc)
	// 등록 푸시 소비
	readWSOut(t, ws, "machines")
	// TEvt 배치를 제어 스트림으로 전송
	a, _ := json.Marshal([]any{map[string]any{"vk": float64(0x41), "fl": 0}})
	m := &protocol.Msg{T: protocol.TEvt, SID: sidHex(sid), A: a}
	if err := protocol.WriteMsg(b, ciph, m, 0); err != nil {
		t.Fatal(err)
	}
	out := readWSOut(t, ws, "klog")
	if out.SID != sidHex(sid) {
		t.Fatalf("sid %q want %q", out.SID, sidHex(sid))
	}
	d, _ := out.D.MarshalJSON()
	if !strings.Contains(string(d), `"vk":65`) {
		t.Fatalf("evt payload: %s", d)
	}
}
