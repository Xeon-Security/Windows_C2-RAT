# noVNC 원격 제어 — 디자인 스펙

**날짜:** 2026-09-20 · **상태:** 승인됨 · **선행:** `2026-09-20-c2-rat-design.md`

## 목적

기존 스냅샷형 화면 뷰어 + SendInput 제어를 **noVNC 기반 실시간 원격 제어**로 확장.

## 구조

```
[noVNC(브라우저)] ⇄ WS /vnc?sid= ⇄ [C2 서버 브리지] ⇄ QUIC bidi 스트림(kind=1) ⇄ [payload RFB 서버]
```

- payload가 RFB 3.8 **서버** 역할(핸드셰이크·프레임버퍼·입력 수신).
- C2 서버는 RFB 바이트를 그대로 파이프(해석 없음).

## 전송

- QUIC 스트림: `[sid u16][kind u8]` — `kind 0` = 기존 화면 프레임(`len u32` + `nonce||ct`), `kind 1` = RFB raw 바이트(양방향).
- RFB 스트림은 QUIC TLS로만 암호화(세션키 이중 암호화 생략 — 브라우저 noVNC가 평문 RFB를 요구, 네트워크 관찰자는 TLS를 못 깨므로 수용).

## RFB 범위

| 항목 | 값 |
|---|---|
| 버전 | 3.8 (`RFB 003.008\n`) |
| 보안 | type None(1) — 전송이 QUIC로 암호화됨 |
| 인코딩 | Tight(7) JPEG 서브인코딩(`0x90`) 전폭 rect |
| 픽셀 포맷 | 32bpp, depth 24, truecolor, big-endian=0, shift R16/G8/B0 |
| 입력 | KeyEvent(keysym→VK), PointerEvent(절대좌표, 좌클릭) |
| 무시 | SetPixelFormat, SetEncodings 내용, ClientCutText |

제외(YAGNI): TLS/VeNCrypt, 클립보드, 커서 모양, 데스크톱 리사이즈, 다중 모니터, Hextile/ZRLE.

## 세션 수명

1. UI "VNC 연결" → DNS `req{vnc}` → payload가 QUIC에 접속해 kind=1 스트림 개통.
2. UI는 동시에 `/vnc?sid=` WS 접속, 서버는 최대 8초 스트림 대기.
3. WS 종료 → 스트림 종료 → payload RFB 루프 종료. 세션당 VNC 1개(중복 거절).

## noVNC 벤더링

- `@novnc/novnc` 1.7.0 (MPL-2.0)의 `core/` + `vendor/` + `LICENSE.txt`를 `server/web/novnc/`에 복사, 기존 `go:embed`로 서빙. 런타임 네트워크 불필요.

## 검증

- 단위(호스트): 핸드셰이크(net.Pipe), Tight-JPEG 바이트 레이아웃, keysym→VK 테이블, 브리지 양방향/타임아웃, kind 파싱.
- E2E(VM): VNC 탭에서 실시간 화면·마우스·키보드 동작.
