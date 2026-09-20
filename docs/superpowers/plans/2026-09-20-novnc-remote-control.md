# noVNC 원격 제어 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** 기존 스냅샷 뷰어/입력 주입을 noVNC 기반 실시간 원격 제어로 확장.

**Architecture:** payload가 RFB 3.8 서버(핸드셰이크·Tight-JPEG 프레임·입력 수신)를 구현하고 QUIC bidi 스트림(kind=1)으로 서버에 접속. C2 서버는 `/vnc?sid=` WebSocket과 그 스트림을 그대로 파이프. UI는 벤더링한 noVNC(`core/rfb.js`)로 접속.

**Tech Stack:** 기존 Go 스택(외부 의존성 추가 없음), `@novnc/novnc` 1.7.0 (MPL-2.0) 벤더링.

스펙: `docs/superpowers/specs/2026-09-20-novnc-remote-control-design.md`

## Global Constraints

- 모듈 `rhkwp`, 새 Go 의존성 금지.
- QUIC 스트림 포맷: `[sid u16 BE][kind u8]` — 0 = 기존 프레임(`len u32` + `nonce||ct`), 1 = RFB raw.
- RFB: 3.8, security None(1), Tight(7)+JPEG(0x90) 전폭 rect, 픽셀포맷 32bpp/depth24/BE0/R16G8B0, 창 이름 = 호스트명.
- 제외: 클립보드·커서·리사이즈·다중모니터·VeNCrypt·Hextile/ZRLE.
- VNC 세션당 1개(중복 409), 스트림 대기 8초.
- noVNC는 `server/web/novnc/`(core/ + vendor/ + LICENSE.txt)에 버전 고정 vendoring, embed로 서빙.
- 검증: 호스트 단위 테스트(net.Pipe 기반, 실소켓 불필요) + 빌드. VM E2E는 사용자.

---

### Task 1: payload RFB 서버 + 스트림 kind 바이트

**Files:**
- Modify: `protocol/msg.go` (CmdVNC 상수), `payload/screen.go` (프레임 헤더에 kind=0), `payload/client.go` (vnc 명령 분기)
- Create: `payload/rfb.go`, `payload/rfb_test.go`, `payload/keysym_test.go`

**Interfaces:**
- Produces: `(*client).serveVNC()`, `rfbServe(rw io.ReadWriter) error`, `rfbHandshake(rw io.ReadWriter, w, h uint16, name string) error`, `writeTightJPEG(w io.Writer, x, y, width, height uint16, jpg []byte) error`, `keysymToVK(ks uint32) (uint16, bool)`, `screenWH() (int, int, error)`, `handlePointer(mask byte, bx, by uint16, last *byte)`

- [ ] **Step 1: 상수/헤더 변경**

`protocol/msg.go`의 명령 상수 블록에 추가:
```go
	CmdVNC      = "vnc"
```

`payload/screen.go` `shoot()`의 프레임 헤더를 kind 바이트 포함으로 변경:
```go
	buf := make([]byte, 2+1+4+len(plain))
	binary.BigEndian.PutUint16(buf[0:2], c.sid)
	buf[2] = 0 // kind: 화면 프레임
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(plain)))
	copy(buf[7:], plain)
```

`payload/client.go` `handle()`의 switch에 추가:
```go
	case protocol.CmdVNC:
		go c.serveVNC()
		return true, nil
```

- [ ] **Step 2: 실패 테스트 작성 (rfb_test.go)**

```go
package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// rfbServe의 핸드셰이크만 검증: 클라이언트 역할을 스크립트로 수행
func TestRFBHandshake(t *testing.T) {
	srv, cli := net.Pipe()
	go func() {
		_ = rfbHandshake(srv, 1920, 1080, "TESTPC")
	}()
	ver := make([]byte, 12)
	if _, err := io.ReadFull(cli, ver); err != nil {
		t.Fatal(err)
	}
	if string(ver) != "RFB 003.008\n" {
		t.Fatalf("version %q", ver)
	}
	if _, err := cli.Write([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	sec := make([]byte, 2)
	if _, err := io.ReadFull(cli, sec); err != nil {
		t.Fatal(err)
	}
	if sec[0] != 1 || sec[1] != 1 {
		t.Fatalf("security list %v", sec)
	}
	if _, err := cli.Write([]byte{1}); err != nil { // None 선택
		t.Fatal(err)
	}
	res := make([]byte, 4)
	if _, err := io.ReadFull(cli, res); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(res) != 0 {
		t.Fatal("security result")
	}
	if _, err := cli.Write([]byte{1}); err != nil { // ClientInit
		t.Fatal(err)
	}
	si := make([]byte, 24+len("TESTPC"))
	if _, err := io.ReadFull(cli, si); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(si[0:2]) != 1920 || binary.BigEndian.Uint16(si[2:4]) != 1080 {
		t.Fatalf("size %v", si[:4])
	}
	if si[4] != 32 || si[5] != 24 || si[3] != 1 {
		t.Fatalf("pixel format %v", si[4:20])
	}
	if got := binary.BigEndian.Uint32(si[20:24]); got != uint32(len("TESTPC")) {
		t.Fatalf("name len %d", got)
	}
	if !bytes.Equal(si[24:], []byte("TESTPC")) {
		t.Fatalf("name %q", si[24:])
	}
}

func TestTightJPEGLayout(t *testing.T) {
	jpg := []byte{0xFF, 0xD8, 0xFF, 0xD9}
	var b bytes.Buffer
	if err := writeTightJPEG(&b, 1, 2, 640, 480, jpg); err != nil {
		t.Fatal(err)
	}
	p := b.Bytes()
	if p[0] != 0 || p[1] != 0 || binary.BigEndian.Uint16(p[2:4]) != 1 {
		t.Fatalf("update hdr %v", p[:4])
	}
	if binary.BigEndian.Uint16(p[4:6]) != 1 || binary.BigEndian.Uint16(p[6:8]) != 2 ||
		binary.BigEndian.Uint16(p[8:10]) != 640 || binary.BigEndian.Uint16(p[10:12]) != 480 {
		t.Fatalf("rect %v", p[4:12])
	}
	if binary.BigEndian.Uint32(p[12:16]) != 7 {
		t.Fatalf("encoding %v", p[12:16])
	}
	if p[16] != 0x90 {
		t.Fatalf("tight ctrl %#x", p[16])
	}
	n := int(p[17])<<16 | int(p[18])<<8 | int(p[19])
	if n != len(jpg) {
		t.Fatalf("len %d", n)
	}
	if !bytes.Equal(p[20:], jpg) {
		t.Fatal("jpeg payload")
	}
}
```

`payload/keysym_test.go`:
```go
package main

import "testing"

func TestKeysymToVK(t *testing.T) {
	cases := []struct {
		ks   uint32
		want uint16
		ok   bool
	}{
		{0xFF0D, 0x0D, true}, // Return
		{0xFF1B, 0x1B, true}, // Escape
		{0xFF52, 0x26, true}, // Up
		{0xFF31, 0x15, true}, // Hangul
		{'a', 0x41, true},
		{'Z', 0x5A, true},
		{'7', 0x37, true},
		{' ', 0x20, true},
		{'.', 0xBE, true}, // VK_OEM_PERIOD (VkKeyScanW)
		{0x01000000, 0, false},
	}
	for _, c := range cases {
		vk, ok := keysymToVK(c.ks)
		if ok != c.ok || (ok && vk != c.want) {
			t.Errorf("keysymToVK(%#x) = %#x,%v want %#x,%v", c.ks, vk, ok, c.want, c.ok)
		}
	}
}
```

- [ ] **Step 3: 실패 확인**

Run: `go test -count=1 ./payload -run "TestRFB|TestTight|TestKeysym" -v`
Expected: FAIL — `undefined: rfbHandshake` 등

- [ ] **Step 4: 구현 (payload/rfb.go)**

핵심 요구사항(그대로 구현):
- `serveVNC()`: QUIC DialAddr(443, ALPN h3, InsecureSkipVerify), OpenStreamSync, `[sid u16][kind=1]` 기록 후 `rfbServe(st)`.
- `screenWH()`: `getDC`/`getCaps`(8=HORZRES, 10=VERTRES)/`releaseDC.Call(0, hdc)` 재사용.
- `rfbServe`: 핸드셰이크 후 메시지 루프.
  - `0` SetPixelFormat → 19B 스킵
  - `2` SetEncodings → 3B 읽고 count u16 → `4*count` 스킵
  - `3` FramebufferUpdateRequest → 9B 읽기 → `grab()` → `writeTightJPEG(rw, 0, 0, uint16(w), uint16(h), jpg)`
  - `4` KeyEvent → 7B: down=b[0], keysym=b[3:7] → `keysymToVK` → `key(vk, b[0]==0)`
  - `5` PointerEvent → 5B: mask, x, y → 픽셀→0..65535 정규화(`x*65535/(w-1)`) → `handlePointer(mask, bx, by, &last)`
  - `6` ClientCutText → 7B 헤더 + u32 길이 데이터 스킵
- `rfbHandshake`: 위 테스트가 고정한 바이트 순서. 픽셀포맷 16B = `{32,24,0,1, 0,255, 0,255, 0,255, 16,8,0, 0,0,0}`.
- `writeTightJPEG`: `{0,0, 0,1}` + rect(x,y,w,h u16×4) + encoding i32=7 + `0x90` + 3B 길이 + JPEG.
- `keysymToVK`: 테이블(제어키/화살표/수정키/F1-F12/한글/ASCII) + 영숫자 직접 + 그 외 ASCII는 `user32dll.NewProc("VkKeyScanW")` (반환이 `0xFFFF`면 실패).
- `handlePointer`: 좌버튼 bit0 엣지 → `meAbs|meMove` + down/up, 이동은 매번.

- [ ] **Step 5: 통과 확인**

Run: `go test -count=1 ./payload -v`
Expected: PASS (기존 4 + 신규 3)

```powershell
go vet ./payload
$env:GOOS='windows'; $env:GOARCH='amd64'; go build -o dist/test.exe ./payload; Remove-Item Env:GOOS, Env:GOARCH
```
Expected: 오류 없음

- [ ] **Step 6: 커밋**

```powershell
git add protocol/msg.go payload/screen.go payload/client.go payload/rfb.go payload/rfb_test.go payload/keysym_test.go
git commit -m "feat(payload): add RFB server and QUIC stream kind byte"
```

---

### Task 2: 서버 RFB 브리지

**Files:**
- Modify: `server/quic.go` (kind 분기 + 스트림 소유권 이전), `server/http.go` (`/vnc` 라우트), `server/sess.go` (`vmu`, `vncWait` 필드)
- Create: `server/vnc.go`, `server/vnc_test.go`

**Interfaces:**
- Consumes: Task 1의 `CmdVNC`; 기존 `sess`, `toClient`, `s.sess`
- Produces: `streamKind(r io.Reader) (uint16, byte, error)`, `(*server).attachVNC(sid uint16, st *quic.Stream) bool`, `(*server).handleVNCWS(http.ResponseWriter, *http.Request)`, `bridge(a, b io.ReadWriteCloser)`

- [ ] **Step 1: 실패 테스트 작성 (server/vnc_test.go)**

```go
package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"rhkwp/protocol"
)

func TestStreamKind(t *testing.T) {
	var b [3]byte
	binary.BigEndian.PutUint16(b[0:], 7)
	b[2] = 1
	sid, kind, err := streamKind(bytesReader(b[:]))
	if err != nil || sid != 7 || kind != 1 {
		t.Fatalf("kind=%d sid=%d err=%v", kind, sid, err)
	}
	if _, _, err := streamKind(bytesReader([]byte{1})); err == nil {
		t.Fatal("want short err")
	}
}

func TestVNCWaiterExclusive(t *testing.T) {
	uc, _ := net.ListenUDP("udp4", nil)
	defer uc.Close()
	base, _ := protocol.BaseKey()
	s, _ := newServer(uc, base)
	if _, ok := s.vncRegister(3); !ok {
		t.Fatal("first register")
	}
	if _, ok := s.vncRegister(3); ok {
		t.Fatal("second register must fail")
	}
	s.vncUnregister(3)
	if _, ok := s.vncRegister(3); !ok {
		t.Fatal("re-register after unregister")
	}
}

func TestBridgeEcho(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	go bridge(a1, b1)
	go func() {
		buf := make([]byte, 4)
		io.ReadFull(b2, buf)
		b2.Write(buf)
	}()
	if _, err := a2.Write([]byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	a2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(a2, got); err != nil {
		t.Fatal(err)
	}
	if got[3] != 4 {
		t.Fatal("echo mismatch")
	}
}

func bytesReader(b []byte) io.Reader { return &sliceReader{b: b} }

type sliceReader struct {
	b []byte
	i int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
```
(`bytes.NewReader`를 써도 되지만 테스트 내 자립형 리더로 통일.)

- [ ] **Step 2: 실패 확인**

Run: `go test -count=1 ./server -run "TestStreamKind|TestVNCWaiter|TestBridge" -v`
Expected: FAIL — `undefined: streamKind` 등

- [ ] **Step 3: 구현**

`server/sess.go`의 `server` 구조체에 필드 추가:
```go
	vmu     sync.Mutex
	vncWait map[uint16]chan *quic.Stream
```
(import `github.com/quic-go/quic-go` 추가)

`server/quic.go`:
```go
// streamKind: [sid u16][kind u8]
func streamKind(r io.Reader) (uint16, byte, error) {
	var h [3]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, err
	}
	return binary.BigEndian.Uint16(h[0:2]), h[2], nil
}
```
`handleQUIC`는 스트림을 받은 뒤:
```go
	sid, kind, err := streamKind(st)
	if err != nil { return }
	ss := s.sess(sid)
	if ss == nil { return }
	handoff := false
	defer func() {
		if !handoff { _ = st.Close() }
	}()
	switch kind {
	case 0:
		var ln [4]byte
		if _, err := io.ReadFull(st, ln[:]); err != nil { return }
		n := binary.BigEndian.Uint32(ln[:])
		... 기존 프레임 처리(복호화·브로드캐스트) ...
	case 1:
		if s.attachVNC(sid, st) { handoff = true }
	}
```
`server/vnc.go`: 위 Interfaces의 함수들. `handleVNCWS`는:
1. `sid` 쿼리 파싱(`strconv.ParseUint(...,16,16)`), 세션 없으면 404
2. `vncRegister` 실패 시 409, defer unregister
3. `websocket.Accept`
4. DNS로 `req{CmdVNC}` 전송(`toClient`)
5. `ch` 또는 8초 타임아웃 대기 → 실패 시 `conn.Close(websocket.StatusInternalError, "vnc timeout")`
6. `websocket.NetConn(ctx, conn, websocket.MessageBinary)` ↔ 스트림 `bridge` + 양쪽 Close

`server/http.go` 라우트:
```go
	mux.HandleFunc("/vnc", s.handleVNCWS)
```

- [ ] **Step 4: 통과 확인**

Run: `go test -count=1 ./server -v` (기존 4 + 신규 3)
```powershell
go vet ./server
$env:GOOS='linux'; $env:GOARCH='amd64'; go build -o dist/c2server ./server; Remove-Item Env:GOOS, Env:GOARCH
```
Expected: PASS + 빌드 성공

- [ ] **Step 5: 커밋**

```powershell
git add server
git commit -m "feat(server): bridge noVNC websocket to payload RFB stream"
```

---

### Task 3: noVNC vendoring + UI

**Files:**
- Create: `server/web/novnc/core/**`, `server/web/novnc/vendor/**`, `server/web/novnc/LICENSE.txt` (vendored @novnc/novnc 1.7.0)
- Modify: `server/http.go` (`/novnc/` 정적 서빙), `server/web/index.html` (VNC 탭)

**Interfaces:**
- Consumes: Task 2의 `/vnc?sid=` WS, Task 1의 `CmdVNC`
- Produces: UI "VNC 연결/끊기" 버튼 + 상태 표시

- [ ] **Step 1: noVNC 벤더링 (네트워크 1회)**

```powershell
$tmp = "C:\Users\Nergis\AppData\Local\Temp\opencode\novnc"; New-Item -ItemType Directory -Force -Path $tmp | Out-Null
Invoke-WebRequest -Uri "https://registry.npmjs.org/@novnc/novnc/-/novnc-1.7.0.tgz" -OutFile "$tmp\novnc.tgz" -UseBasicParsing
tar -xzf "$tmp\novnc.tgz" -C $tmp
New-Item -ItemType Directory -Force -Path server\web\novnc | Out-Null
Copy-Item -Recurse -Force "$tmp\package\core" server\web\novnc\core
Copy-Item -Recurse -Force "$tmp\package\vendor" server\web\novnc\vendor
Copy-Item -Force "$tmp\package\LICENSE.txt" server\web\novnc\LICENSE.txt
(Get-ChildItem -Recurse server\web\novnc -File | Measure-Object Length -Sum).Sum
```
Expected: 약 581KB / 56+ 파일

> kali 등 다른 환경에서 재현할 때도 같은 명령(Go 툴체인만 있으면 됨). vendoring 후에는 네트워크 불필요.

- [ ] **Step 2: 정적 서빙 (`server/http.go`)**

embed 선언 확장 + 라우트:
```go
//go:embed web/index.html web/novnc
var webFS embed.FS
...
	sub, err := fs.Sub(webFS, "web/novnc")
	if err == nil {
		mux.Handle("/novnc/", http.StripPrefix("/novnc/", http.FileServer(http.FS(sub))))
	}
```
(import `io/fs` 추가)

- [ ] **Step 3: UI (`server/web/index.html`)**

pane()의 설정 섹션 위에 추가:
```html
    <h3>VNC (실시간 원격 제어)</h3>
    <div>
      <button id="b-vnc">VNC 연결</button>
      <button id="b-vncd">연결 끊기</button>
      <span id="vncst" style="color:#789"></span>
    </div>
    <div id="vncc"></div>
```
스크립트(전역 `let rfb = null;` + 이벤트 배선):
```js
  let rfb = null;
  $("b-vnc").onclick = async () => {
    if (rfb || !cur) return;
    rq("vnc");
    const { default: RFB } = await import("./novnc/core/rfb.js");
    $("vncst").textContent = "연결 중…";
    rfb = new RFB(document.getElementById("vncc"), `ws://${location.host}/vnc?sid=${cur.sid}`);
    rfb.addEventListener("connect", () => { $("vncst").textContent = "연결됨"; });
    rfb.addEventListener("disconnect", () => { $("vncst").textContent = "끊김"; rfb = null; });
  };
  $("b-vncd").onclick = () => { if (rfb) rfb.disconnect(); };
```
CSS: `#vncc canvas { max-width:100%; border:1px solid #444 }` 추가.

- [ ] **Step 4: 검증**

```powershell
go build ./server
$env:GOOS='linux'; $env:GOARCH='amd64'; go build -o dist/c2server ./server; Remove-Item Env:GOOS, Env:GOARCH
```
Expected: 오류 없음 (embed 갱신). 스크립트 블록은 임시 파일로 추출해 `node --check`.

- [ ] **Step 5: 커밋**

```powershell
git add server/http.go server/web
git commit -m "feat(web): vendor noVNC 1.7.0 and add live VNC tab"
```

---

### Task 4: 문서/최종 검증

- 스펙·플랜(이 문서)과 기존 플랜의 편차 목록에 noVNC 항목 추가
- E2E 체크리스트에 "VNC 탭: 실시간 화면 + 마우스/키보드 동작" 추가
- 전체 `go test -count=1 ./...` + 최종 브랜치 리뷰(서브에이전트)

---

## 실행 완료 메모

- Task 1 브리프 수정(승인): 핸드셰이크 테스트의 픽셀포맷 오프셋(si[6]/si[7]) — 원문은 si[3](height 상위 바이트)를 검사해 통과 불가였음.
- Task 2 구현자 수정(승인): 8초 타임아웃 경로의 늦은 스트림 드레인(누수 방지).
- Task 3 리뷰 Minor 수리: 비동기 import 경합/머신 전환 시 상태 표시 가드.
- 알려진 제약: payload/rsrc_windows_amd64.syso(requireAdministrator 매니페스트) 때문에 비관리자 셸에서 go test ./payload가 실행되지 않음(740). 관리자 셸에서 실행하거나 테스트 동안 .syso를 잠시 길 것. kali의 make test는 payload 테스트를 실행하지 않으므로 영향 없음.

## 변경(사용자 요청): 새 탭 독립 뷰어

- `server/web/vnc.html` 추가 — `?sid=` 로 접속하는 독립 noVNC 페이지(운영자 UI 임베드 제거).
- `server/http.go` — `web/vnc.html` embed + `/vnc.html` 라우트(페이지 서밍 헬퍼로 index와 통합).
- `server/web/index.html` — 인페이지 RFB 임베드/상태/끊기 버튼 제거, "새 탭에서 VNC 열기"(`window.open('/vnc.html?sid=')`)로 대체.
- UI의 `rq("vnc")` 제거: `/vnc` WS 접속 시 서버 브리지가 payload에 `CmdVNC`를 보내므로 불필요(중복 스트림 요청도 함께 제거됨).

## 변경(사용자 요청): noVNC 기본 UI 사용

- npm 패키지에는 `app/`이 없어 GitHub 릴리스(v1.7.0) tarball로 교체 번들링:
  `server/web/novnc/` = `app/ core/ vendor/ vnc.html vnc_lite.html defaults.json mandatory.json package.json LICENSE.txt AUTHORS` (129 파일, ~1.3MB).
  런타임에 필요 없는 `po/ docs/ tests/ utils/ snap/`는 제외(번역은 `app/locale/*.json`로 동작).
- 커스텀 `server/web/vnc.html` + `/vnc.html` 라우트 제거(삭제).
- 운영자 UI의 VNC 버튼은 noVNC 기본 UI를 새 탭으로 엽니다:
  `/novnc/vnc.html?autoconnect=1&resize=scale&reconnect=1&path=%2Fvnc%3Fsid%3D<sid>`
  (`path`는 상대 URL로 해석되므로 앞에 `/`를 붙여 `/vnc?sid=`로 지정; 서버 브리지가 payload RFB 스트림을 열어줌)
