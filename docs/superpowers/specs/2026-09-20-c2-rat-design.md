# C2 RAT 시뮬레이터 — 디자인 스펙

**날짜:** 2026-09-20 · **상태:** 승인됨 · **환경:** Kali + Win10 VM (VirtualBox)

> **⚠️ 전송 계층 대체됨:** 이 문서의 전송 계층(`## 프로토콜` 절의 `세션 부트스트랩 (DNS 채널)`, `DNS 채널 (UDP/53)`, `QUIC 채널 (UDP/443)`)은 더 이상 유효하지 않다. 모든 C2 트래픽은 단일 HTTP/3(QUIC/UDP 443) 채널로 통합되었다. 대체 설계는 [`2026-09-21-http3-mimicry-design.md`](./2026-09-21-http3-mimicry-design.md)를 참고한다.

## 목적

win10에서 `test.exe` 실행 → kali의 서버에 자동 접속. 입력·설정·화면을 kali 브라우저에서 실시간 접근. 트래픽은 DNS(UDP/53) + HTTP/3 유사 QUIC(UDP/443)로 위장, 세션키 암호화.

## 레이아웃 / 빌드

| 경로 | 내용 |
|------|------|
| `payload/` | 클라이언트, `GOOS=windows GOARCH=amd64` 정적 단일 exe (`test.exe`) |
| `server/` | kali C2 서버, UDP + HTTP |
| `web/` | 서버에 `go:embed` — 단일 HTML + 바닐라 JS, 프레임워크 없음 |
| `Makefile` | 두 빌드 |

의존성: `golang.org/x/sys`(windows syscall), `golang.org/x/crypto`(AES-GCM), `github.com/quic-go/quic-go`(HTTP/3 위장).


## 프로토콜

### 공용

- 메시지 payload: AES-256-GCM (랜덤 nonce 포함). 헤더: `seq | frag_idx | frag_total | payload`.
- 세션키: RAM에만, 프로세스 종료 시 소멸. 파일/디스크 기록 없음.

### 세션 부트스트랩 (DNS 채널)

1. 클라이언트 → DNS: 기본키(32바이트 hex, 빌드 시 하드코딩 상수)로 암호화된 REG 메시지(머신명 포함).
2. 서버 → DNS: 매 커넥션 랜덤 AES-256 세션키 + 세션 ID, 기본키로 AES-GCM 암호화하여 회신.
3. 이후 양 방향 모두 해당 세션키 사용.

### DNS 채널 (UDP/53) — ~~제거됨~~

- 제어: 화면 캡처 요청, 키보드/마우스 입력 이벤트, 시스템정보 요청, 설정 명령(벽지/호스트명/레지스트리/서비스), 문자열 응답.
- DNS 쿼리/응답 포맷 내부 필드에 프래그먼트 분할(단위 포켓 ≤1200B), 수신측 세션 ID + frag index로 재조립, 5초 타임아웃.

### QUIC 채널 (UDP/443) — ~~대체됨~~

- 화면 JPEG(1프레임 반환 방식) 등 대형 페이로드 스트림.
- HTTP/3 유사: `:path = /stream/{sess}` 로 일반 웹 트래픽 위장.
- 스트림 내부도 공용 헤더 + 세션키 AES-GCM.

## 클라이언트 기능 (test.exe)

- **시스템 정보:** 호스트명, 유저, OS, IP, 프로세스 목록(toolhelp32)
- **화면:** 요청 시 1프레임 JPEG(q80, primary monitor) 반환 (QUIC)
- **원격제어 FULL:** SendInput — 키보드, 마우스(이동/클릭/드래그/스크롤)
- **설정:** 벽지 변경(SystemParametersInfoW), 호스트명 변경(SetComputerNameExW, 재기동 필요 시 표시), 레지스트리 읽기/쓰기, 서비스 목록/시동/중지

## 서버 + UI (kali)

- UDP/53 리스너 + 재조립 + 암호화, HTTP :8080 웹 UI.
- UI: 머신 목록(연결 PC) → 클릭 시 탭: 화면 / 입력 / 정보 / 설정. websocket 양방향.
- 에러 처리: DNS 파싱 실패, 미지션 세션, 프래그먼트 타임아웃 → 로그만, 연결 유지.
- 서버 상태(세션)는 RAM에만.

## 검증

1. kali: raw DNS/QUIC 패킷으로 페이크 클라이언트 스모크(부트스트랩→명령 1종).
2. win10 VM: `test.exe` 실행 → UI에서 4탭 전 기능 동작 확인.
