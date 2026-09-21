package main

import (
	"net/http"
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

// TestDecoyJunkTrainEndpoints: 정크 트레인이 의존하는 커버 스토리 계약 —
// /v1/config는 JSON, /static/app.js는 JavaScript로 응답해야 실제 SDK/브라우저 트래픽처럼 보인다.
func TestDecoyJunkTrainEndpoints(t *testing.T) {
	mux := http.NewServeMux()
	serveDecoy(mux)

	// (a) /v1/config → 200 + JSON Content-Type (정크 트레인의 설정 조회 스텁)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/config", nil))
	if w.Code != 200 {
		t.Fatalf("/v1/config: code=%d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("/v1/config: Content-Type=%q, want application/json", ct)
	}

	// (b) /static/app.js → 200 + JavaScript Content-Type (정크 트레인의 자산 조회)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/static/app.js", nil))
	if w.Code != 200 || w.Body.Len() == 0 {
		t.Fatalf("/static/app.js: code=%d len=%d", w.Code, w.Body.Len())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("/static/app.js: Content-Type=%q, want javascript", ct)
	}
}
