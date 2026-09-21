package protocol

import "encoding/json"

const (
	TReg  = "reg"
	TSKey = "skey"
	TReq  = "req"
	TRes  = "res"
	TInp = "inp"
	TEvt = "evt" // payload → 서버 일방 push(키로거 이벤트)
	TBeat = "hb"  // payload → 서버 하트비트(세션 유지), 서버 → payload ack
)

const (
	CmdSysinfo  = "sysinfo"
	CmdProcs    = "procs"
	CmdCapture  = "capture"
	CmdWall     = "wall"
	CmdHost     = "host"
	CmdRegRead  = "regread"
	CmdRegWrite = "regwrite"
	CmdSvcs = "svcs"
	CmdSvcCtl = "svcctl"
	CmdVNC    = "vnc"
	CmdKeylog = "keylog"
)

// req 의 A 필드 형태: {"cmd":"...","args":{...}}
type Msg struct {
	T    string          `json:"t"`
	ID   string          `json:"id,omitempty"`
	OK   *bool           `json:"ok,omitempty"`
	A    json.RawMessage `json:"a,omitempty"`
	D    json.RawMessage `json:"d,omitempty"`
	Host string          `json:"host,omitempty"` // reg: 머신명
	SID  string          `json:"sid,omitempty"`  // skey/res: "04x" 세션 표시
	K    string          `json:"k,omitempty"`    // skey: b64(32B 세션키)
	Tok string `json:"tok,omitempty"` // skey: Bearer 토큰
}

func (m *Msg) Encode() ([]byte, error) { return json.Marshal(m) }
func (m *Msg) Decode(b []byte) error   { return json.Unmarshal(b, m) }

func (m *Msg) Cmd() string {
	var a struct{ Cmd string }
	if m.A != nil {
		_ = json.Unmarshal(m.A, &a)
	}
	return a.Cmd
}

func (m *Msg) Args() map[string]any {
	var a struct{ Args map[string]any }
	if m.A != nil {
		_ = json.Unmarshal(m.A, &a)
	}
	return a.Args
}

// Flat: inp 처럼 A가 평면 args인 메시지용
func (m *Msg) Flat() map[string]any {
	var v map[string]any
	if m.A != nil {
		_ = json.Unmarshal(m.A, &v)
	}
	return v
}

func (m *Msg) Res(id string, ok bool, data any) *Msg {
	var d json.RawMessage
	if data != nil {
		d, _ = json.Marshal(data)
	}
	return &Msg{T: TRes, ID: id, OK: &ok, D: d}
}
