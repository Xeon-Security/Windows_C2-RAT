package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMsgRoundtrip(t *testing.T) {
	a, _ := json.Marshal(map[string]any{"cmd": CmdWall, "args": map[string]any{"jpg": "QUJD"}})
	m := &Msg{T: TReq, ID: "ab", A: a, Tok: "tok123"}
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
	if g.Tok != "tok123" {
		t.Fatalf("tok %q", g.Tok)
	}
}

func TestMsgRes(t *testing.T) {
	r := (&Msg{T: TReq, ID: "ab"}).Res("ab", false, map[string]string{"err": "boom"})
	b, _ := r.Encode()
	var g Msg
	if err := g.Decode(b); err != nil {
		t.Fatal(err)
	}
	if g.T != TRes || g.OK == nil || *g.OK {
		t.Fatalf("res %+v", g)
	}
	if len(g.D) == 0 || !strings.Contains(string(g.D), "err") {
		t.Fatalf("want failure detail in d, got %q", string(g.D))
	}
}
