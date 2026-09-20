package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

func TestEvtWsBroadcast(t *testing.T) {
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
	// 초기 machines 푸시 소비
	if _, _, err := ws.Read(ctx); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal([]any{map[string]any{"vk": float64(0x41), "fl": 0}})
	m := &protocol.Msg{T: protocol.TEvt, SID: sidHex(sid), A: a}
	plain, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sc.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range protocol.FragOffsets(len(ct)) {
		h := protocol.TunHdr{Sid: sid, Idx: o.Idx, Tot: o.Tot}
		if _, err := c.Write(protocol.FragBuild(txid(), false, h, ct[o.Start:o.Start+o.Len])); err != nil {
			t.Fatal(err)
		}
	}
	var out wsOut
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		if out.T == "klog" {
			break
		}
	}
	if out.SID != sidHex(sid) {
		t.Fatalf("sid %q want %q", out.SID, sidHex(sid))
	}
	d, _ := out.D.MarshalJSON()
	if !strings.Contains(string(d), `"vk":65`) {
		t.Fatalf("evt payload: %s", d)
	}
}
