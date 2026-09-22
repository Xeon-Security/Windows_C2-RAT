# AGENTS.md

Go 모듈 `rhkwp` (Go 1.26.3). Windows payload + Linux/Kali C2 서버. 코드 주석·문서는 한국어 기본, 커밋 제목은 영문 Conventional Commits.

## 구조

- `protocol/` — payload와 서버가 공유하는 유일한 패키지: HTTP/3 클라이언트(h3.go), 프레임·암호화(frame.go, cipher.go), 메시지(msg.go), 위장 셰이핑(mask.go)
- `payload/` — `package main`, **Windows AMD64 전용**. `GOOS=windows`로만 빌드·검사 가능
- `server/` — `package main`, Linux 서버. `server/web/`(UI, noVNC 1.7.0 vendored, decoy 사이트)는 `go:embed`로 바이너리에 포함 — 웹 자산 수정은 서버 재빌드해야 반영
- 모듈명 `rhkwp`는 고유명이므로 import는 `rhkwp/protocol` (오타 아님)
- `docs/superpowers/specs/` — 설계 스펙. 코드 주석의 "스펙 §x"는 `2026-09-21-http3-mimicry-design.md`를 가리킴

## 명령

```bash
make test              # 유일한 검증 게이트: go vet + go test (protocol/server) + payload 크로스 vet
make SERVER=<ip>       # payload(garble→upx) + server 전체 빌드 → dist/
make payload SERVER=<ip>
make server
make clean
```

- 단일 테스트: `go test ./server -run TestName -v`, `go test ./protocol -run TestName`
- `go build ./...`, `go test ./payload`은 Linux에서 **실패한다**(`syscall.NewLazyDLL`). 검증은 항상 `make test`
- server 테스트는 외부 서비스·픽스처 없이 127.0.0.1 임시 포트에 실제 QUIC/WS 서버를 띄우는 자체 완결형 통합 테스트

## 함정

- **payload 테스트는 Windows 전용**: `payload/rsrc_windows_amd64.syso`가 requireAdministrator 매니페스트를 심어 자동 링크되므로 Windows에서도 **관리자 셸**에서만 `go test ./payload`가 된다(또는 테스트 동안 .syso 제거). Linux의 `make test`는 payload 테스트를 실행하지 않으므로 무관
- **`payload/app.manifest`는 소스일 뿐**: 실제 효과는 체크인된 `.syso`에서 나옴. manifest 수정 시 .syso 재생성이 필요하지만 재생성 스크립트는 저장소에 없음
- **C2 주소는 base64로 주입**: garble `-literals`가 `-ldflags -X` 문자열을 난독화하지 못하므로 Makefile이 base64로 인코딩해 넣고 payload가 실행 시 디코딩(`payload/main.go serverAddr`)
- **garble GOROOT 문제**: GOROOT가 모듈 캐시(`go/pkg/mod/golang.org/toolchain@...`)를 가리키면 garble 실패 — README의 `~/sdk/go1.26.3` 복사 절차를 따를 것
- garble/upx 없이 빌드: `make GARBLE=go GARBLE_FLAGS= payload UPX=`
- **서버·payload는 함께 배포**: 와이어 호환성 없음. `protocol/msg.go`·`frame.go` 변경은 breaking이며 커밋에 `refactor!` 등 `!` 표시됨
- `protocol/h3.go`의 `DisableCompression: true`는 위장용 고정 헤더 세트 유지 목적 — 되돌리지 말 것. `InsecureSkipVerify`도 자체 서명 랩 전제(스펙 D2)
- 포매터·린터 설정 없음. 강제 검사는 `go vet`뿐. `gofmt -l`에 이미 걸리는 파일 4개(msg.go, elevate.go, elevate_test.go, settings.go)가 있으므로 전역 재포맷은 diff 소음만 만들지 말 것
- `// ponytail:` 주석은 의도적 단순화·known limitation 마커 — 고치려 하지 말 것

## 협약

- 커밋: Conventional Commits 영문 제목(`feat(server):`, `fix:` …), 와이어 breaking은 `!`. 본문은 한국어 가능
- 프로젝트 전제: 소유·허가된 격리된 실험 환경 전용(README 경고) — 기능을 추가할 때도 이 전제를 유지
- 빌드·실행 상세는 README가 정본. 이 파일은 README에 없는 작업 함정만 다룸
