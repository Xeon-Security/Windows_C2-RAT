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
	tr    *http3.Transport
	front string
	mask  Mask

	mu  sync.Mutex
	tok string
	sid uint16

	closeOnce sync.Once
	closeErr  error
}

func DialH3(ctx context.Context, cfg H3Config) (*H3Conn, error) {
	tlsConf := &tls.Config{
		ServerName:         cfg.Front,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, // 자체 서명 랩 전제 (스펙 D2)
	}
	tr := &http3.Transport{TLSClientConfig: tlsConf, DisableCompression: true, QUICConfig: &quic.Config{
		MaxIdleTimeout:  cfg.Mask.Idle,
		KeepAlivePeriod: cfg.Mask.KeepAlive,
	}}
	qc, err := quic.DialAddr(ctx, cfg.Addr, tlsConf, tr.QUICConfig)
	if err != nil {
		return nil, err
	}
	return &H3Conn{qc: qc, cc: tr.NewClientConn(qc), tr: tr, front: cfg.Front, mask: cfg.Mask}, nil
}

// Close: QUIC 연결과 transport(고루틴)를 함께 정리한다. 멱등(두 번 호출해도 안전).
func (c *H3Conn) Close() error {
	c.closeOnce.Do(func() {
		connErr := c.qc.CloseWithError(0, "")
		trErr := c.tr.Close()
		if trErr != nil {
			c.closeErr = trErr
		} else {
			c.closeErr = connErr
		}
	})
	return c.closeErr
}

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
		URL:   &url.URL{Scheme: "https", Host: c.front, Path: path},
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
		_ = str.Close()
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		_ = str.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		// 서버가 거부(401 토큰 폐기/만료, 500 등)한 스트림을 성공으로 오인하지 않는다.
		// 같은 실패 경로에서 스트림이 누수되지 않도록 정리한다.
		str.CancelWrite(0)
		_ = str.Close()
		return nil, fmt.Errorf("protocol: %s status %d", path, resp.StatusCode)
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
		d := 3*time.Second + cfg.Mask.Jitter()
		if d < time.Second {
			d = time.Second // 음수/0 오버라이드가 핫루프 즉시 재시도를 못 하게 하한
		}
		log.Printf("register retry in %v: %v", d, err)
		select {
		case <-ctx.Done():
			return nil, 0, nil, ctx.Err()
		case <-time.After(d):
		}
	}
}
