# HTTP/3 위장 전환 — 디자인 스펙

**날짜:** 2026-09-21 · **상태:** 승인됨 (구현 완료) · **선행:** `2026-09-20-c2-rat-design.md`, `2026-09-20-novnc-remote-control-design.md` · **계획:** `../plans/2026-09-21-http3-mimicry.md`

## 1. 목적

모든 C2 트래픽을 **단일 HTTP/3(QUIC/UDP 443) 세션**으로 통합한다. 관찰자(수동 DPI·능동 프로브)에게 "한 사이트에 붙은 평범한 HTTP/3 클라이언트"로 보이게 하는 것이 목표다. 프로토콜 위장 기법은 **AmneziaWG 3.1** 문서의 메커니즘을 HTTP/3 맥락으로 번역해 적용한다(§7 매핑).

성공 기준:

1. Wireshark가 트래픽을 `QUIC` → `HTTP/3`으로 디섹션하고, 요청/응답 헤더·경로·상태코드가 정상 파싱된다.
2. 프레임·명령·VNC·스크린샷이 전부 같은 QUIC 연결 위에서 동작한다(별도 채널 없음).
3. 서버가 나중에 기동해도 payload가 재등록하고, UI에 머신이 뜬 뒤 전 기능이 동작한다(기존 동작 보존).
4. `make test` 통과 + 기존 UI/명령 표면 변화 없음.

## 2. 가정과 결정 (검토 필요)

| # | 결정 | 내용 | 대안 |
|---|------|------|------|
| **D1** | **DNS 채널 제거** | bootstrap·명령·프레임·VNC 전부 HTTP/3로 이동. `:53` 리스너와 `protocol/dnstun.go` 삭제 | DNS를 폴백으로 유지(위장 일관성 저하, 코드 중복) |
| **D2** | **자체 서명 인증서 유지 + 파일 지정 옵션** | 기본은 런타임 생성(프런트 도메인 SAN). `-cert/-key`로 실제 인증서 주입 가능 | ACME/Let's Encrypt 자동화(YAGNI) |
| **D3** | **프런트 도메인 = `<ip-dashed>.sslip.io`** | payload·서버가 같은 함수로 유도. SNI=Host=인증서 SAN=decoy 사이트가 일관됨 | 실도메인 고정, 또는 도메인 미사용(IP만) |
| **D4** | **엔드투엔드 AES-256-GCM 유지** | 세션키는 register 응답에서 base key로 감싸 전달. TLS 위에 한 겹 더 | TLS만 신뢰(구현 단순, MITM 시 평문) |
| **D5** | **웹 UI(:8080)와 noVNC 경로 불변** | 브라우저 구간은 기존 ws 그대로 | — |
| **D6** | **커버 스토리 = 세션 리플레이/제품 분석 SDK** | 스크린샷=리플레이 스냅샷, 이벤트 스트림=텔레메트리, VNC=라이브 뷰 | 임의 사이트, CDN 정적 호스팅 |

D1이 가장 큰 변경이다. "완전히 HTTP/3처럼"을 위해 DNS 트래픽을 남기지 않는 쪽을 기본안으로 잡았다. DNS를 유지하려면 §10의 삭제 작업만 빼면 되고, 나머지 설계는 그대로 성립한다.

## 3. 위협 모델 — 무엇이 실제로 보이는가

위장 작업의 우선순위를 정하기 위한 정리. QUIC는 핸드셰이크 완료 후 모든 것을 암호화하므로, **DPI가 볼 수 있는 것은 한정적**이다.

| 계층 | 관찰자가 보는 것 | 이번 설계의 대응 | 한계 |
|------|------------------|------------------|------|
| QUIC Initial | ClientHello(Initial은 DCID에서 유도한 키로 누구나 복호 가능): SNI, ALPN, transport params, cipher suite/확장 순서(=JA3/JA4), 1200B 패딩 | SNI=프런트 도메인, ALPN=`h3`, quic-go v1 기본, Initial 1200B 패딩(기본값) | **L1** ClientHello 지문은 Go `crypto/tls` 고정 — Chrome/Firefox와 다름. quic-go는 TLS 구현을 교체할 수 없음 |
| QUIC 전송 | 패킷 크기 분포, 버스트 모양, 주기성, 연결 재사용/0-RTT 여부, Retry 발생 여부 | 콘텐츠 패딩(§6.3), 타이밍 지터, 정크 트레인, 연결 1개 재사용, Retry 비활성 | — |
| HTTP/3 계층 | (암호화로 안 보임) TLS 종단/MITM 시에만 프레임·헤더·바디 | 진짜 HTTP/3 프레임(SETTINGS/HEADERS/DATA) + 그럴듯한 경로·헤더·상태코드 | — |
| 능동 프로브 | TCP/UDP 443 접속 시 응답 내용, 인증서, `Alt-Svc` | decoy 사이트 + TCP/443 미러 + `Alt-Svc: h3=":443"` | **L2** 자체 서명 체인이라 브라우저는 경고. `-cert/-key`로 해소 가능 |

**L1은 이번 범위에서 해결하지 않는다.** 해결하려면 QUIC Initial 패킷을 직접 만들어 ClientHello를 스냅샷으로 치환해야 하고(AmneziaWG의 CPS I1과 동급 작업), quic-go 내부 키 유도·헤더 보호를 재구현해야 한다. §12 비목표에 명시한다.

## 4. 구조

```
[Windows payload]                     [Kali C2 서버]                    [운영자 브라우저]
  h3 client  ── HTTP/3 / UDP 443 ──▶  http3.Server (:443)
     │                                  ├─ /v1/*        C2 핸들러          ┌── ws :8080 ──▶ web UI
     │                                  ├─ decoy 사이트  (능동 프로브 대응)  │
     │                                  └─ TCP :443     Alt-Svc + decoy    └── ws /vnc ──▶ noVNC
     │
     ├─ POST /v1/register   (base key 암호화 reg → sid+key+token)
     ├─ POST /v1/stream     (bidi, 하이재킹) ← 명령/입력/evt/하트비트
     ├─ POST /v1/snapshot   (AES-GCM JPEG)  → ws {t:"frame"} 브로드캐스트
     └─ POST /v1/live       (bidi raw RFB)  → attachVNC → ws /vnc 브리지
```

- **QUIC 연결 1개**를 세션 수명 동안 재사용한다(`quic.Conn` + `http3.ClientConn`). 브라우저가 오리진당 연결 1개를 유지하는 것과 같은 모양이며, 프레임마다 새 핸드셰이크를 하던 기존 방식보다 눈에 덜 띈다.
- 끊기면 기존 재시도 루프(5초)로 재접속·재등록한다.

## 5. HTTP 표면 (커버 스토리 정합)

모든 경로는 "제품 분석/세션 리플레이 SDK" 서사에 맞춘다.

| 메서드 | 경로 | 요청 | 응답 | 대응 기능 |
|--------|------|------|------|-----------|
| POST | `/v1/register` | base key로 감싼 `reg` (호스트명) | base key로 감싼 `skey`(sid, 세션키, 토큰) | 부트스트랩 |
| POST | `/v1/stream` | 프레이밍된 세션키 암호문 (bidi 스트림) | 동일 | 명령·응답·입력·evt·하트비트 |
| POST | `/v1/snapshot` | AES-GCM(JPEG) | `204` | 화면 캡처 |
| POST | `/v1/live` | raw RFB 바이트 (bidi) | raw RFB 바이트 | noVNC 원격 제어 |
| GET | `/`, `/static/*`, `/robots.txt`, `/favicon.ico` | — | decoy 사이트 | 정크 트레인·능동 프로브 |
| POST·GET | `/v1/config` | (빈 본문) | 가짜 플래그 JSON | 정크 트레인 |

- **인증:** register 응답의 32B 랜덤 토큰을 `Authorization: Bearer <token>`으로 보낸다. 서버는 토큰→세션 매핑으로 sid를 찾는다. 커스텀 헤더나 경로 내 sid 노출이 없다(사설 헤더는 그 자체가 지문).
- **헤더:** `User-Agent`(SDK 형태), `Accept`, `Content-Type: application/octet-stream`, `Accept-Encoding` 고정 세트. 브라우저 흉내(`sec-ch-ua` 등)는 쓰지 않는다 — 클라이언트가 브라우저가 아니므로 부자연스럽다.
- **상태코드:** 정상 `200`/`204`, 토큰 불일치 `401`, 라우팅 실패 `404`(decoy 404 페이지와 동일 형태).

## 6. 와이어 포맷

### 6.1 스트림 프레이밍

스트림은 바이트 열이므로 메시지 경계를 명시한다.

```
wire = [u32 BE len(CT)] [CT]
CT   = AES-256-GCM(PT)                // 기존 protocol.Cipher 재사용
PT   = [u32 BE jsonLen] [json] [pad…] // pad는 랜덤 바이트
```

- `json`은 기존 `protocol.Msg` JSON이다. 즉 **메시지 스키마·상태코드·명령 집합은 그대로**이고 전송만 바뀐다.
- `readMsg`는 `len` 상한(8MiB, 기존 `maxFrags` 상당)과 `jsonLen ≤ len(PT)`를 검증한다.
- 단일 메시지 스트림(snapshot)은 프레이밍 없이 `CT`만 본문에 싣는다(HTTP 본문 길이가 경계).
- **정직성 노트:** 스크린샷 업로드(`/v1/snapshot`)는 단일 비프레이밍 본문이라 패딩을 의도적으로 우회한다 — 크기 분포가 셰이핑되지 않는다.

### 6.2 부트스트랩

1. payload → `POST /v1/register`, 본문 = `base.Seal(reg JSON)`.
2. 서버: 호스트명으로 세션 생성(또는 기존 세션 재사용 — `host`+원격 주소 기준, 기존 로직 유지), 응답 = `base.Seal(skey JSON)` — `Msg{SID, K: b64(세션키), Tok: b64(토큰)}`.
   - **정직성 노트:** 세션 재사용은 **호스트명 + 클라이언트 IP** 기준이다(포트 제외 — HTTP/3는 재연결마다 소스 포트가 바뀜). 랩 가정: 주소당 호스트명 하나(호스트명당 payload 하나).
3. 이후 모든 요청은 Bearer 토큰 + 본문은 세션키로 암호화.

`protocol.Msg`에 `Tok` 필드 하나만 추가한다.

### 6.3 셰이핑 (AmneziaWG S/J 파라미터 번역)

| 파라미터 | 의미 | 기본값 |
|----------|------|--------|
| `PadMin`/`PadMax` | 메시지·본문에 덧붙이는 랜덤 패딩 범위(바이트) | 64 / 896 |
| `JitMin`/`JitMax` | 주기적 전송(하트비트, 정크 트레인) 전 지터 범위 | 40ms / 400ms |
| `Junk` | 세션 시작 시 보내는 정크 요청 수(Jc 대응) | 2 |
| `KeepAlive` | QUIC keep-alive 주기 | 20s |
| `Idle` | 최대 유휴 타임아웃 | 60s |
| `UA` | User-Agent 문자열 | `ReplaySDK/2.4.1 (Windows 10.0.19045; x64)` |

- 패딩은 "메시지 크기 버킷"에 맞추되 MTU를 넘지 않는다(초과 시 잘라서 최소 패딩만).
- `Pad`/`Jit`는 매 전송마다 범위 내 균등 추출. 고정값(예: `PadMin == PadMax`)도 허용 — AmneziaWG의 "단일 고정값 지정"과 동일한 사용법.
- 파라미터는 코드 상수 + payload 런타임 플래그(`-mask`)로 덮어쓸 수 있게 한다(실험 편의). 설정 파일·디스크 기록 없음(RAM-only 원칙).

## 7. AmneziaWG 3.1 메커니즘 매핑

| AmneziaWG 3.1 | HTTP/3 번역 | 채택 |
|---------------|-------------|------|
| 동적 헤더 H1–H4 (패킷 타입별 랜덤 식별자) | QUIC 헤더는 RFC 9000 고정 — 앱 계층에서 대응 불가. 대신 QUIC 버전(v1/v2) 선택만 세션별 고정값으로 사용 | 부분 |
| 패킷 길이 랜덤화 S1–S4 (랜덤 접두 바이트) | 콘텐츠 패딩 `PadMin`/`PadMax` (§6.3) | ✅ |
| CPS I1–I5 (실제 프로토콜 패킷 스냅샷) | 우리는 **실제 QUIC/HTTP3**을 쓰므로 불필요. ClientHello 지문 치환(L1)이 이 항목의 진짜 대응이며 이번 범위 밖 | ✗ |
| 정크 트레인 Jc/Jmin/Jmax | 세션 시작 시 정크 요청 `Junk`건(예: `/v1/config`, `/static/app.js`)을 랜덤 크기·지연으로 전송 | ✅ |
| 헤더 보호 (ChaCha20) | QUIC 헤더 보호가 표준으로 이미 적용됨 | 내장 |
| 콘텐츠 패딩 (ContentPaddingAddition) | `PadMin`/`PadMax` — MTU 상한 내 랜덤 | ✅ |
| 커스텀 타이밍 (재핸드셰이크/keepalive/타임아웃 범위) | `KeepAlive`, `Idle` 고정 + 하트비트/정크 전송에 `JitMin`/`JitMax` 지터 | ✅ |
| 랜덤 트레일러 (MTU 인지 꼬리 바이트) | 동일 패딩 경로에서 처리(MTU 초과 방지) | ✅ |
| 쿠키 응답 비활성 (능동 프로브 지문 제거) | 서버 `VerifySourceAddress` 비활성(기본값 유지, Retry 미발생) + 쿠키/재시도 응답 없음 | ✅ |
| — | decoy 사이트 + TCP/443 `Alt-Svc` (능동 프로브 대응, AmneziaWG에 없는 항목) | 추가 |

## 8. 서버

### 8.1 수신

- `http3.Server{TLSConfig, QUICConfig, Handler, ConnContext}` 하나를 `-h3`(기본 `:443`)에서 `Serve(net.PacketConn)`로 구동. `net.PacketConn`을 직접 열어 테스트에서 임의 포트를 쓸 수 있게 한다.
- TLS: 런타임 생성 자체 서명 ECDSA P-256, SAN = 프런트 도메인(`DNSNames`), `NotBefore` = -1h, `NotAfter` = +90d. `-cert/-key`가 주어지면 파일 로드로 대체.
- `QUICConfig{MaxIdleTimeout: Idle, KeepAlivePeriod: KeepAlive, Allow0RTT: false}` (0-RTT는 §12 참고).
- TCP `:443` 미러: 같은 cert로 `http.Server`를 띄워 decoy 사이트를 서빙하고 모든 응답에 `Alt-Svc: h3=":443"; ma=86400`을 붙인다(`SetQUICHeaders` 사용). `-tls 0`이면 비활성.

### 8.2 decoy 사이트

- `server/web/decoy/`에 `go:embed`로 포함. 파일: `index.html`(제품 소개 한 페이지), `static/app.js`, `static/app.css`, `robots.txt`, `favicon.ico`(16×16 PNG).
- C2 경로 외 모든 경로는 이 핸들러가 처리하고, 미지의 경로는 decoy 404 페이지를 반환한다.

### 8.3 핸들러

| 핸들러 | 동작 |
|--------|------|
| `handleRegister` | 본문(base key 복호) → 세션 생성/재사용 → `skey` 응답(base key 암호화). `pushMachines()` |
| `handleStream` | 토큰 인증 → `http3.HTTPStreamer`로 스트림 하이재킹 → `sess.ctl` 등록 → 프레임 루프(`TRes` 브로드캐스트, `TEvt` klog, `TBeat` ack). 종료 시 `sess.ctl = nil` |
| `handleSnapshot` | 토큰 인증 → 본문 복호 → 모든 ws에 `{t:"frame"}` |
| `handleLive` | 토큰 인증 → 스트림 하이재킹 → `attachVNC(sid, stream)` (기존 대기/타임아웃 로직 재사용) |

### 8.4 세션 저장소 (`server/sess.go`)

- `sess`에 `tok string`, `ctl *h3Writer`(뮤텍스로 감싼 스트림 쓰기), `remote string` 추가. `key/defrag/addr` 등 UDP 전용 필드는 제거.
- `toClient(sid, msg)`: `ctl != nil`이면 스트림에 프레이밍 전송, 없으면 오류(기존 UI 오류 표시 동작 유지).
- 토큰 인덱스 `tokmap map[string]uint16`(RAM 전용). 세션 만료 시 함께 제거.
- `reaper`/`expireIdle`은 유지(`at`은 register·프레임 수신·스트림 활동 시 갱신).

## 9. payload

- `payload/main.go`: UDP 소켓 생성 제거, `-front` 플래그 추가, `dial → register → 루프` 구조 유지(서버 미기동 시 3초 간격 재시도).
- `payload/client.go`: `send/loop` → `protocol.H3Conn`의 control 스트림 읽기/쓰기로 치환. `beatLoop`는 지터를 섞은 주기 전송으로 유지.
- `payload/screen.go`: `shoot()` → `POST /v1/snapshot`.
- `payload/rfb.go`: `serveVNC()` → `OpenBidi("/v1/live")` 후 기존 `rfbServe(st)` 재사용.
- Windows 전용 코드(입력·후킹·GDI)는 손대지 않는다.

## 10. 삭제·변경 대상

| 경로 | 처리 |
|------|------|
| `protocol/dnstun.go`, `protocol/dnstun_test.go` | 삭제 (DNS 터널) |
| `protocol/frame.go`, `protocol/mask.go`, `protocol/h3.go` (+테스트) | 신규 |
| `protocol/msg.go` | `Tok` 필드 추가 |
| `server/quic.go` | `server/h3.go`로 대체(자체 서명 생성 로직은 계승) |
| `server/sess.go` | UDP 루프·`FragBuild` 경로 제거, 토큰/ctl 추가 |
| `server/main.go` | `-udp` 제거, `-h3`/`-tls`/`-front`/`-cert`/`-key` 추가 |
| `server/web/decoy/` | 신규 |
| `server/smoke_test.go`, `server/rereg_test.go` | HTTP/3 가짜 클라이언트 기준으로 재작성 |
| `README.md` | 실행 옵션·구성도·전제 갱신 |

`payload/*.go`의 Windows 로직(커맨드 핸들러)은 변경하지 않는다.

## 11. 검증

**단위(호스트, `make test`):**

- `protocol`: 패딩 범위/상한, 프레이밍 왕복, 손상된 길이 거부, `FrontForIP` 유도, `Mask` 기본값.
- `protocol/h3`: 실제 `http3.Server` 테스트 서버 상대 — register→세션키, 토큰 인증, bidi 스트림 왕복.
- `server`: register/재등록, 토큰 불일치 401, snapshot → ws 프레임 브로드캐스트, `/v1/live` 하이재킹 → `attachVNC` 브리지, decoy 404, Alt-Svc 헤더.

**수동(VM, 체크리스트):**

1. Wireshark: `quic` 필터 → ALPN `h3`, SNI = 프런트 도메인, Initial 1200B. `http3` 디섹션에서 `POST /v1/stream` 헤더/`200` 확인.
2. `curl -k --http3 https://<ip>:443/` → decoy 페이지, `curl -k https://<ip>:443/`(TCP) → decoy + `Alt-Svc`.
3. UI 4탭(화면/입력/정보/설정) + noVNC 실시간 제어 + 키로거 동작.
4. 서버를 payload보다 늦게 기동 → 재등록 후 전 기능 동작.
5. 패딩 통계: `tshark` 로 패킷 크기 분포가 고정 패턴으로 반복되지 않는지 확인.

## 12. 비목표·한계

- **L1 ClientHello/JA4 지문** (Go `crypto/tls`) — 해결하지 않는다. 필요하면 별도 스펙(Initial 패킷 커스터마이즈 또는 CPS형 데코이 패킷)으로 분리한다.
- **L2 인증서 신뢰 사슬** — 기본 자체 서명. 실도메인 + `-cert/-key`로만 해소된다.
- 0-RTT/세션 재개 — 이번 범위 밖(재전송 위험 + 구현 복잡도). 필요 시 후속.
- HTTP/3 datagrams(RFC 9297), extended CONNECT(RFC 9220), WebTransport — 사용하지 않는다. 우리 용도는 일반 요청 스트림으로 충분하고, 드문 확장은 오히려 지문이 된다.
- DNS 폴백 없음(D1). 차단 환경 대응이 필요해지면 후속 스펙.
- 기존 스펙의 제약은 유지: **세션·키는 RAM 전용**, 서버/payload 동시 업그레이드 필요(와이어 호환 없음), UI/`/vnc`는 신뢰된 LAN 전제.

### 구현 결과

호스트에서 검증된 사실 (2026-09-21, `http3-mimicry` 브랜치):

- `make test` 통과 — `go vet ./protocol ./server` + `go test ./protocol ./server` + `GOOS=windows GOARCH=amd64 go vet ./payload`.
- `go test ./protocol -race`·`go test ./server -race` 통과 (레이스 검출 없음).
- 패딩 셰이핑은 실제 와이어 바이트로 검증됨: `TestH3PaddingObservableOnWire`가 같은 TBeat ack의 프레임 길이를 `PadMin/PadMax = 0` vs `512`로 측정해 프레임 길이 차이(delta) ≥ 512를 확인.
- decoy 정크 트레인 엔드포인트 검증됨: `/v1/config` → 200 + `application/json`, `/static/app.js` → 200 + JavaScript (`TestDecoyJunkTrainEndpoints`).
- DNS 터널 제거 확인: `grep -rn 'FragBuild\|FragParse\|dnstun' --include='*.go' .` 결과 0건.
- Windows payload는 여전히 컴파일·링크됨 — `GOOS=windows GOARCH=amd64 go vet ./payload` 통과, 산출물은 `PE32+ (GUI) x86-64`, UPX 전 약 7.9 MB.

**수동 검증 보류 (미실행):** 구현 환경에 Windows VM과 외부 관찰자가 없어 §11 수동 체크리스트는 실행하지 못했다. 다음 항목은 배포 전 수동 확인이 필요하다.

1. Wireshark: `quic` 필터 → ALPN `h3`, SNI = 프런트 도메인, Initial 1200B. `http3` 디섹션에서 `POST /v1/stream` 헤더/`200` 확인.
2. `curl -k --http3 https://<ip>:443/` → decoy 페이지, `curl -k https://<ip>:443/`(TCP) → decoy + `Alt-Svc`.
3. VM에서 UI 4탭(화면/입력/정보/설정) + noVNC 실시간 제어 + 키로거 동작, 서버 재기동 후 재등록.

**구현 중 발견된 표면적 편차 (기록용):**

- `Alt-Svc`의 `ma` 값은 quic-go `SetQUICHeaders`가 고정하는 `ma=2592000`이다(§8.1·계획에 스케치된 `86400`이 아님).
- payload `-mask` 플래그는 `protocol.Mask`를 JSON 디코드하는데, `JitMin/JitMax/KeepAlive/Idle`이 `time.Duration` 필드라 커스텀 JSON 태그 없이 **정수 나노초**로 받는다(예: `"KeepAlive": 20000000000` = 20s).

## 13. 실행 중 계획 변경

계획(`../plans/2026-09-21-http3-mimicry.md`)은 작성 시점의 예상이며, 실행 중 아래 결함이 발견되어 수정되었다. 계획 파일은 그대로 두고 여기에 기록한다.

- 계획 Task 5가 HTTP/3 핸들러가 존재하기 전에 DNS 기반 테스트(`smoke_test.go`·`ws_test.go`)를 재작성하도록 지시 → 핸들러가 먼저 필요해 재작성은 Task 6로 이동.
- `server/quic.go`가 UDP/443에 바인딩해 새 HTTP/3 리스너와 충돌 → Task 5에서 삭제(원시 QUIC 프레이밍은 더 이상 사용하지 않음).
- 계획의 `http.FileServer` 404 단언은 커스텀 404 페이지 없이는 실패 → `server/web/decoy/404.html` 추가.
- 계획이 요구한 Windows-VM E2E 단계는 이 환경에서 실행 불가 → 호스트 실행 가능한 게이트(`make test`, `-race`, 패딩 와이어 테스트, 빌드)로 대체하고, VM 체크리스트는 §12 구현 결과의 수동 검증 보류 항목으로 이관.
- 계획 스케치의 `DialH3`는 `http3.Transport`를 누수 → `H3Conn`에 transport를 저장하고 `Close()`에서 연결과 함께 닫도록 수정.
