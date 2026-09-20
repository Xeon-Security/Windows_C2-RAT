package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"

	websocket "nhooyr.io/websocket"

	"rhkwp/protocol"
)

//go:embed web/index.html web/vnc.html web/novnc
var webFS embed.FS

type uiMsg struct {
	SID  string         `json:"sid"`
	T    string         `json:"t"`
	ID   string         `json:"id,omitempty"`
	Cmd  string         `json:"cmd,omitempty"`
	Args map[string]any `json:"args,omitempty"`
}

func (s *server) serveHTTP(port int) {
	mux := http.NewServeMux()
	page := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := webFS.ReadFile(name)
			if err != nil {
				http.Error(w, "no ui", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b)
		}
	}
	mux.HandleFunc("/vnc.html", page("web/vnc.html")) // 새 탭 독립 뷰어
	mux.HandleFunc("/", page("web/index.html"))
	if sub, err := fs.Sub(webFS, "web/novnc"); err == nil {
		mux.Handle("/novnc/", http.StripPrefix("/novnc/", http.FileServer(http.FS(sub))))
	}
	mux.HandleFunc("/ws", s.handleWS)
	mux.HandleFunc("/vnc", s.handleVNCWS)
	log.Fatal(http.ListenAndServe(fmt.Sprintf(":%d", port), mux))
}

func (s *server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	conn.SetReadLimit(4 << 20) // 지 업로드(b64 JPEG) 수용
	node := &wsNode{c: conn}
	s.addWS(node)
	defer func() {
		s.delWS(node)
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()
	s.pushMachines()
	ctx := context.Background()
	for {
		_, b, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var u uiMsg
		if json.Unmarshal(b, &u) != nil {
			continue
		}
		sid64, err := strconv.ParseUint(u.SID, 16, 16)
		if err != nil {
			continue
		}
		switch u.T {
		case "req":
			a, _ := json.Marshal(map[string]any{"cmd": u.Cmd, "args": u.Args})
			if err := s.toClient(uint16(sid64), &protocol.Msg{T: protocol.TReq, ID: u.ID, A: a}); err != nil {
				d, _ := json.Marshal(map[string]string{"err": err.Error()})
				no := false
				node.send(&wsOut{T: "res", SID: u.SID, ID: u.ID, OK: &no, D: d})
			}
		case "inp":
			a, _ := json.Marshal(u.Args)
			if err := s.toClient(uint16(sid64), &protocol.Msg{T: protocol.TInp, A: a}); err != nil {
				log.Printf("inp: %v", err)
			}
		}
	}
}
