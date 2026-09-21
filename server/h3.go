package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"rhkwp/protocol"
)

// serveDecoy: 능동 프로브 대응용 정적 사이트 (스펙 §8.2)
func serveDecoy(mux *http.ServeMux) {
	sub, err := fs.Sub(webFS, "web/decoy")
	if err != nil {
		panic(err)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") { // C2 경로는 h3Handler가 별도 등록
			serveDecoy404(w)
			return
		}
		serveDecoyFile(w, r, sub)
	})
	mux.HandleFunc("/v1/config", func(w http.ResponseWriter, r *http.Request) { // 정크 트레인용 스텁 (스펙 §5)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"flags":{"replay":true,"sample":0.1}}`))
	})
}

// serveDecoyFile: decoy 자산을 서빙하고, 미지 경로는 404.html로 응답 (스펙 §8.2)
// 경로는 path.Clean으로 정규화해 sub-FS 밖 탈출을 막는다.
func serveDecoyFile(w http.ResponseWriter, r *http.Request, sub fs.FS) {
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	if _, err := fs.Stat(sub, name); err != nil {
		serveDecoy404(w)
		return
	}
	http.FileServer(http.FS(sub)).ServeHTTP(w, r)
}

// serveDecoy404: decoy 404 페이지를 상태 404로 응답 (능동 프로브가 사이트 구조를 추측하지 못하게)
func serveDecoy404(w http.ResponseWriter) {
	b, err := webFS.ReadFile("web/decoy/404.html")
	if err != nil {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(b)
}

// selfSignedCert: 프런트 도메인 SAN을 가진 자체 서명 ECDSA P-256 인증서 (스펙 §8.1, D2)
func selfSignedCert(front string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: front},
		DNSNames:     []string{front},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// newH3Server: 인증서·셰이핑 설정을 반영한 HTTP/3 서버 (스펙 §8.1)
func newH3Server(h http.Handler, cert tls.Certificate, mask protocol.Mask) *http3.Server {
	return &http3.Server{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{MaxIdleTimeout: mask.Idle, KeepAlivePeriod: mask.KeepAlive},
		Handler:    h,
	}
}

// h3Handler: decoy 사이트 + C2 엔드포인트 스텁.
// Task 6이 아래 4개 501 스텁을 실제 C2 핸들러(register/stream/snapshot/live)로 교체한다.
func (s *server) h3Handler() http.Handler {
	mux := http.NewServeMux()
	serveDecoy(mux)
	stub := func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not implemented", http.StatusNotImplemented)
	}
	mux.HandleFunc("/v1/register", stub)
	mux.HandleFunc("/v1/stream", stub)
	mux.HandleFunc("/v1/snapshot", stub)
	mux.HandleFunc("/v1/live", stub)
	return mux
}

// frontDefault: 첫 비루프백 IPv4를 프런트 도메인으로 유도 (스펙 §8.1, D3).
// 네트워크 I/O 없음, 실패 시 빈 문자열.
func frontDefault() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP
		if ip == nil || ip.To4() == nil || ip.IsLoopback() {
			continue
		}
		return protocol.FrontForIP(ip)
	}
	return ""
}
