package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// b64: base64 표준 인코딩 헬퍼 (skey.K 필드용)
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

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
		// 고정 헤더 세트 외 누설 금지: DisableCompression 미설정 시 accept-encoding: gzip 가 붙는다.
		if v := r.Header.Get("Accept-Encoding"); v != "" {
			t.Errorf("unexpected Accept-Encoding header %q", v)
		}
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

// TestH3OpenBidiRejectsNon200: 서버가 401(토큰 폐기/만료)을 돌려주면 OpenBidi는 스트림이 아니라
// 상태를 담은 오류를 반환해야 한다 (리뷰 Finding 1).
func TestH3OpenBidiRejectsNon200(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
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
	if err == nil {
		_ = b.Close()
		t.Fatal("OpenBidi must reject a 401 response, got nil error")
	}
}

// TestH3CloseIdempotent: Close()는 두 번 호출해도 패닉 없이 안전해야 한다 (전송/연결 정리).
func TestH3CloseIdempotent(t *testing.T) {
	addr, _ := testH3Server(t, http.NewServeMux())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := DialH3(ctx, H3Config{Addr: addr, Front: "test.local", Mask: DefaultMask()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}
