package protocol

import (
	"encoding/json"
	"testing"
)

func TestMsgRoundtrip(t *testing.T) {
	a, _ := json.Marshal(map[string]any{"cmd": CmdWall, "args": map[string]any{"jpg": "QUJD"}})
	m := &Msg{T: TReq, ID: "ab", A: a}
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var g Msg
	if err := g.Decode(b); err != nil {
		t.Fatal(err)
	}
	if g.Cmd() != CmdWall {
		t.Fatalf("cmd %q", g.Cmd())
	}
	if g.Args()["jpg"] != "QUJD" {
		t.Fatalf("args %v", g.Args())
	}
}

func TestMsgRes(t *testing.T) {
	r := (&Msg{T: TReq, ID: "ab"}).Res("ab", false, map[string]string{"err": "x"})
	b, _ := r.Encode()
	var g Msg
	if err := g.Decode(b); err != nil {
		t.Fatal(err)
	}
	if g.T != TRes || g.OK == nil || *g.OK {
		t.Fatalf("res %+v", g)
	}
}
