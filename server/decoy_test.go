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
