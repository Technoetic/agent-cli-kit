# CLI Kit

**한국어** · [English](README.en.md)

외부 런타임 의존성이 없는 Node.js(`>=22.16.0`) 툴킷이자 3개 호스트(Claude Code · Codex · Antigravity) 공용 플러그인입니다. AI 에이전트가 MES·ERP·티켓팅·텔레메트리 같은 원격 운영 시스템을 **읽기 전용**으로 안전하게 조회할 수 있도록 70바이트 API 키, Tier-1 자격 증명 주입 프록시(DNS 리바인딩 방지 dial pinning + 요청 스머글링 차단 + FSM 프로토콜 게이트), 위변조 방지 감사 체인·완전성 영수증, MCP `2026-07-28` OAuth 2.1/CIMD 검증·스킬 번들 고정·정적 스캐너, RFC 9449 DPoP(RFC 9864/9964)·ML-DSA 서명, PostgreSQL Track A/B 격리 DDL, Heartbeat 다중 슬롯 추측 프리페치·백채널 음성 응답기·상주 데몬, 53개 정적 보안 감사기(`C01`–`C53`)를 제공합니다.

[![Verify CI](https://github.com/Technoetic/cli-kit/actions/workflows/verify.yml/badge.svg)](https://github.com/Technoetic/cli-kit/actions/workflows/verify.yml) ![Node.js >= 22.16.0](https://img.shields.io/badge/node-%3E%3D22.16.0-339933) ![Zero runtime dependencies](https://img.shields.io/badge/dependencies-0-0E7490) ![53 static controls](https://img.shields.io/badge/controls-53%20(C01--C53)-1D4ED8) ![MIT License](https://img.shields.io/badge/license-MIT-475569)

<!-- md-viz:start:example -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/working-example-dark.svg">
  <img src="docs/art/working-example.svg" width="640" alt="CLI Kit은 읽기 요청만 70B 키 주입과 검증을 거쳐 반환하고 쓰기·오타 키를 즉시 차단한다. 에이전트 샌드박스에는 원문 키가 0 B이다. 정상 GET 조회는 Tier-1 프록시에서 70B 키를 주입하고 HMAC-SHA256·서명 커서 검증을 거쳐 20 EA를 이십 개입니다로 반환한다. DELETE 쓰기 시도는 프록시에서 405와 종료 코드 77로 차단되고, 오타가 섞인 70B 키는 오프라인 CRC32 검사에서 DB 조회 0회와 종료 코드 65로 거부된다">
</picture>
<!-- md-viz:end:example -->

[빠른 시작](#빠른-시작) · [원하는 작업 찾기](#원하는-작업-찾기) · [오프라인 음성 응답 체험](#오프라인-음성-응답-체험) · [아키텍처와 흐름](#아키텍처와-흐름) · [70바이트 통합 키 형식](#70바이트-통합-키-형식) · [음성 지연과 상주 데몬](#음성-지연과-상주-데몬) · [플러그인 설치](#ai-코딩-에이전트-플러그인-설치) · [저장소 구조](#저장소-구조) · [문서](#문서) · [정직한 적용 범위 한계](#정직한-적용-범위-한계)

**CLI Kit**은 **RFC 10095 (BCP 249)**, **RFC 9700 (BCP 240)**, **RFC 9457**, **RFC 9449 / 9864 / 9964 (DPoP)**, **RFC 9728 / 8707 / 9207 / CIMD**, **RFC 9421 / FIPS 204 ML-DSA**, **IETF `draft-ietf-httpapi-ratelimit-headers-12`**, **NIST SP 800-63B-4**, **OWASP Agentic Top 10 (2026)** 표준을 설치 의존성 없는 Node.js 모듈, 엄격한 JSON CLI, Python 3.12 표준 라이브러리 음성 응답기로 구현합니다.

**[v0.12.2](docs/releases/v0.12.2.md)**부터 저장소 주소는 [Technoetic/cli-kit](https://github.com/Technoetic/cli-kit)입니다. 패키지·플러그인 ID와 실행 명령은 `agent-cli-kit`을 유지합니다. 기존 복제본은 `git remote set-url origin https://github.com/Technoetic/cli-kit.git`으로 연결 주소를 갱신할 수 있습니다.

**v0.15.0:** PostgreSQL simple-query 스머글링(CVE-2026-126196)·고정 달러 인용 `DO $tag$` 보간(CVE-2026-126197) 정적 통제 **`C53`**(총 **53개, `C01`–`C53`**)과 `PG_SESSION_RESET_SQL`·IntentGuard 읽기 전용 SQL 복구 검증기(`validateReadOnlySqlRecovery`), SARIF 무음 드롭 검증(`verifySarifManifest`)·OWASP Agentic 태그·시크릿/BYOK 마스킹, 권한 에포크 취소 폐쇄 레지스트리(`createAuthorityEpochRegistry`, 3값 `CLOSED|PARTIAL|UNKNOWN` + `may_act`/배치 토큰 RS 거부), ProtoGuard FSM 프로토콜 게이트(`createProtocolGate`)·즉시 킬 스위치(`session.kill()`), Blame Laundering 방지 외부 완전성 영수증(`signCompletenessReceipt`/`verifyCompletenessReceipt`·`proxy.sealCompletenessReceipt()`), MEDISLICE 역방향 인과 슬라이싱(`sliceCausalChain`)·Perron 고유벡터 가드 배치(`rankGuardPlacement`), Batch-LRU 관측 캐시(`createObservationCache`)·무손실 열 접기(`foldRepeatedRows`/`unfoldRepeatedRows`), 방관 구문 탐지(`detectDismissiveAsides`)·스킬 컬렉션 충돌/하네스 평가(`scanSkillCollection`)·스캔 선행 핀 갱신(`scanGatedPinRefresh`), BioQ/AstroQ/NextRxiv 미흡수 계약(`X-BioQ-Cache`, `410`/`413`/`416`/`422`/`403 locked`, `isObservationHandleStale`, `extractEmptyHints`, `buildDescribeCensus`, `createPayloadVault`, `stripCrossOriginAuthOnRedirect`, `sanitizePublicRemoteUrl`, `buildLocalOnlyParams`, `buildChildSafeEnv`, 강화 `install-cli.sh`, `pinned` vs `offered_unpinned` 키 신뢰 앵커)을 추가했습니다. [릴리스 노트](docs/releases/v0.15.0.md)
**v0.14.0:** Tier-1 프록시에 선택형 런타임 작업 여권·단조 감쇠 위임·능력 세션 중재(`taskPassportPolicy` `forbidWildcard`/RFC 9396 `authorization_details`, `draft-hamr-oauth-agent-delegation-05` `Agent-Delegation` 체인, CapFlow `createCapabilitySession`/`quarantineAgentMessage`)와 중재자 서명 DSSE 행위 영수증(`actionReceiptSigner`)을 연결했습니다. 비가환 유계 BFS 다경로 정규화(`canonicalizeMultiPath`, `mcp-pin scan --multipath`)·이모지 변이 선택자 은닉 탐지(`detectEmojiSmuggling`), 오프라인 정책 리플레이 시뮬레이터(`lib/policy-replay.mjs`, `audit-log replay`), NextRxiv `v3.0.0`(2단계 `dry_run`→`digest`→`confirm`·명시적 시간대 강제·64 KiB 비밀 스니프·BYOK 헤더 마스킹·`529`)·BioQ `v1.0.0`(`403` 비과금 자격 오류 5종)·AstroQ `v1.26.0`(`rate_limited_heavy`/`fanout`/`busy`·호스트별 회로차단·`corpus_scope`) 계약 차분, 복합 스킬 번들 스캐너(`scanSkillBundle`, `mcp-pin scan --skill-dir`), 결정적 ITR 핸들 질의(`createObservationHandle`/`interrogateObservation`)를 추가하고 정적 통제를 **52개(`C01`–`C52`)**로 확장했습니다. [릴리스 노트](docs/releases/v0.14.0.md)
**v0.13.0:** CLI-First 9원칙 실측(1페이지 명령 인덱스·점진 공개 2단계 `buildTwoStageIndex`·병렬 안전 읽기 계약·원시 스택트레이스 금지 `formatCliError`), 첫 청크 선택 `rankFirstChunk`와 `read-result --rank-first-chunk`, BabelTox/theriac 유사문자 폴딩·번역문 동시 스캔(`scanPromptDefenseText`/`scanTranslations`), 스킬 공급망 `C41` 확장·`pinSkillBundle().executables[]`, 파일시스템 capability 세탁 분류(`classifyToolCapabilities` 경로 인자 승격·`detectPathTraversalArgs`·`generateToolPolicy`), 비-HTTP egress `C46`·`createPinnedLookup`, UDS 권한 `C47`·`listenHardenedUnixSocket`/`proxy --socket-mode`, 재시도 안전 계약(`buildRetrySafetyContract`/`describeRetryPlan`), 태스크 패스포트·`act` 토큰 체인(`lib/task-auth.mjs`), in-toto Statement v1·DSSE 봉투·타임스탬프 앵커를 추가하고 정적 통제를 **48개(`C01`–`C48`)**로 확장했습니다. [릴리스 노트](docs/releases/v0.13.0.md)
**v0.12.0:** PostgreSQL 2026 CVE(`PG_PRIVILEGE_AUDIT_SQL`·NUL 바이트 가드·`C27`/`C31` 업그레이드)와 `C41`–`C42`(42개 통제), 브로커/SSRF 비정규 IPv4·스머글링·`Content-Disposition` 차단, MCP `2026-07-28` OAuth 2.1/CIMD 검증기·스킬 번들 고정·정적 스캐너(`mcp-pin scan`), BioQ/AstroQ 청구 가능성·다중 패널·수치 근거 검증 계약 및 `landrun` 템플릿, Heartbeat 다중 슬롯 추측 프리페치·백채널/렌더링 접두사(Node↔Python), DPoP RFC 9864 `Ed25519`·RFC 9964 `ML-DSA-65` 민첩성을 추가했습니다. [릴리스 노트](docs/releases/v0.12.0.md)
**v0.11.0:** Tier-1 프록시 DNS 리바인딩 다이얼 고정·인코딩 시크릿 마스킹·센티넬 차단, 변조 탐지 감사 체인(`audit-log verify`), 40개 보안 통제(`C01`–`C40`), 3값 인식론·유계 SSE 계약, ETUDE/ToolTweak MCP 고정·충돌 탐지, RFC 9449 DPoP·ML-DSA-65/87 서명, Node/Python 추측 음성 프리페치·바지인을 추가했습니다. [릴리스 노트](docs/releases/v0.11.0.md)

## 빠른 시작

**Node.js** `>=22.16.0`만 있으면 `npm install` 없이 바로 실행할 수 있습니다. (음성 단건 검증은 **Python 3.12** 표준 라이브러리만으로도 독립 실행됩니다.)

1. 저장소를 복제하고 전체 테스트 매니페스트와 문서-코드 일치 검사를 실행합니다.

```sh
git clone https://github.com/Technoetic/cli-kit.git
cd cli-kit
npm run verify
```

2. 계정이나 네트워크 없이 합성 픽스처로 오프라인 음성 수량 응답을 확인합니다.

```sh
python -I -B python/agent_cli_voice.py answer --params-file examples/voice/answer.json
node bin/agent-cli-kit.mjs voice answer --params-file examples/voice/answer.json
node bin/agent-cli-kit.mjs voice plan --params-file examples/voice/plan.json
node bin/agent-cli-kit.mjs voice score --params-file examples/voice/score.json
```

3. 70바이트 읽기 전용 키를 발급하고 정상/불량 기준 프로젝트를 53개 보안 통제로 정적 감사합니다.

```sh
node bin/agent-cli-kit.mjs key mint --vendor agk --env live
node bin/agent-cli-kit.mjs key gitleaks --vendor agk
node bin/agent-cli-kit.mjs audit --project examples/good-service --fail-on-finding
node bin/agent-cli-kit.mjs audit --project examples/bad-service
node bin/agent-cli-kit.mjs audit --project examples/bad-service --format sarif
```

4. 기계 판독 CLI 스키마·압축 음성 인덱스, PostgreSQL Track A/B DDL, 오프라인 합성 벤치마크를 확인합니다.

```sh
node bin/agent-cli-kit.mjs schema
node bin/agent-cli-kit.mjs schema --compact
node bin/agent-cli-kit.mjs pg-sql --track a --schema app --table work_orders --view v1_work_orders
node bin/agent-cli-kit.mjs pg-sql --track b --schema app --table work_orders --view v1_work_orders --app-role app_owner --agent-role agent_ro
node scripts/bench-read-optimization.mjs
node scripts/bench-voice-latency.mjs
node scripts/bench-voice-daemon.mjs
```

## 원하는 작업 찾기

| 원하는 작업 | 사용할 명령 · 모듈 |
|---|---|
| 검증된 단건 수량을 한국어·영어 음성 문장으로 투영하고 Heartbeat 다중 슬롯 추측 프리페치·백채널·렌더링 접두사·바지인·턴 예산을 관리 | `voice answer` · `voice plan` · `voice score` · `lib/voice-session.mjs` · `python/agent_cli_voice.py` · [`docs/voice-answers.md`](docs/voice-answers.md) |
| 70바이트 읽기 전용 API 키 발급, 0-I/O CRC32 검증, Gitleaks 규칙 생성 | `key mint\|verify\|gitleaks` · `lib/key.mjs` · [70바이트 통합 키 형식](#70바이트-통합-키-형식) |
| 에이전트 샌드박스에 원문 키를 숨기고 로컬 프록시에서 Bearer 주입·인코딩 마스킹·스머글링 차단·FSM 게이트·감사 체인·완전성 영수증 기록 | `proxy` · `audit-log verify` · `lib/proxy.mjs` · `lib/audit-chain.mjs` |
| CLI·API·PostgreSQL·플러그인·스킬 코드를 53개 통제(`C01`–`C53`)와 SARIF로 감사 | `audit` · `lib/audit.mjs` · [`docs/controls.md`](docs/controls.md) |
| 관리형(Track A) 또는 전용(Track B) PostgreSQL 읽기 격리 DDL, NUL 가드, 세션 초기화 SQL 및 읽기 전용 SQL 복구 검증기 | `pg-sql --track a\|b` · `lib/pg.mjs` · [정직한 적용 범위 한계](#정직한-적용-범위-한계) |
| 서명된 Keyset 페이지 커서, RateLimit 헤더, Unicode/Spotlighting 정화, MCP OAuth 2.1/CIMD·RFC 9449/9864/9964 DPoP·ML-DSA 서명 | `cursor sign\|verify` · `ratelimit build` · `scrub` · `dpop verify` · `lib/transport.mjs` · `lib/dpop.mjs` · `lib/http-message-signature.mjs` |
| 읽기 응답 압축·열 접기, 3값 인식·청구 가능성·다중 패널·수치 근거 검증, Batch-LRU 관측 캐시, 유계 SSE, 호출 예산, ETag/304 캐시 적용 | `lib/read-result.mjs` · `lib/compact.mjs` · `lib/overview.mjs` · [`docs/read-result.md`](docs/read-result.md) |
| 저지연 음성 빠른 경로(`--voice`, `--prefer-snapshot`)와 상주 루프백 데몬 실행 | `lib/voice.mjs` · `lib/voice-daemon.mjs` · [음성 지연과 상주 데몬](#음성-지연과-상주-데몬) |
| MCP 도구/프롬프트/리소스/지시문·스킬 번들 고정, 컬렉션/스캔 선행 핀 갱신, 충돌/오타 탐지, Landlock·인스톨러 스캐폴딩 | `mcp-pin sign\|verify\|scan\|capabilities\|collisions` · `scaffold --include-installer` |

## 오프라인 음성 응답 체험

`v0.9.0`에서 추가된 `voice answer`는 일치하는 단일 행의 수량이 `20`이고 단위가 `EA`이면 한국어로 **이십 개입니다.** 를 생성합니다. 확정된 `0`은 **영 개입니다.** 로 발화하며, 결측·오래된 기준일·단위 불일치·모호한 데이터는 발화 텍스트를 생성하지 않고 종료 코드 `65`로 보류합니다.

```console
$ python -I -B python/agent_cli_voice.py answer --params-file examples/voice/answer.json
{"contract":"agent-cli-kit/voice/answer/v1","ok":true,"speakable":true,"status":"ok","value":"20","unit":"EA","asOf":"2026-03-10","text":"이십 개입니다."}
```

통화 환경에서는 Python 3.12 또는 Node.js 워커 1개를 상주 상태로 유지합니다. 발화 종료 후 `380 ms`가 지났다면 예시 계획(`examples/voice/plan.json`)은 조회에 최대 `160 ms`를 배정합니다. **1,000 ms 목표**는 호출자가 첫 번째 정확한 수량을 실제로 듣는 시점까지를 뜻하므로 실제 오디오 타이밍 측정이 필요합니다. 끼어들기 취소, 최신 기준일 확인, Python 신뢰 호스트 리더(`python/voice_reader.py`) 및 시험 절차는 [음성 통합 가이드](docs/voice-answers.md)를 참고하십시오.

## 아키텍처와 흐름

<!-- md-viz:start:architecture -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/architecture-dark.svg">
  <img src="docs/art/architecture.svg" width="640" alt="세 호스트와 음성 워커가 무의존 계층을 공유한다. AI 코딩 호스트, 음성 워커 → CLI Kit v0.15.0 (런타임 의존성 0): CLI · 감사, 프록시 · 키, 음성 데몬 → 원격 읽기 API, PostgreSQL">
</picture>
<!-- md-viz:end:architecture -->

아래 시퀀스는 에이전트 샌드박스에 원문 키를 노출하지 않고 Tier-1 로컬 프록시, 70바이트 키 검증, 서명된 Keyset 커서, 응답 정화를 거쳐 읽기 결과를 돌려주는 요청 흐름입니다.

```mermaid
sequenceDiagram
    participant A as AI 에이전트 CLI (키 0 B)
    participant P as Tier-1 로컬 프록시
    participant G as 읽기 전용 API 게이트
    participant D as PostgreSQL Track A/B

    A->>P: GET /v1/agent/ro/work-orders (If-None-Match)
    Note over P: GET/HEAD·경로 허용 목록 검사<br>클라이언트 Authorization 제거 후<br>호스트 70B Bearer 키 주입
    P->>G: HTTPS GET (redirect manual, 고정 UA)
    Note over G: 0-I/O CRC32 → O(1) key_id<br>HMAC-SHA256 timingSafeEqual<br>서명 커서 v2 검증
    G->>D: SET LOCAL read_only + timeout / FORCE RLS
    D-->>G: 제한된 컬럼 행 (<= 100건)
    G-->>P: 200 JSON 또는 304 Not Modified (RateLimit draft-12)
    Note over P: 3xx 리다이렉트 차단 (304 통과)<br>원문 키 마스킹·Unicode 정화·no-store 강제
    P-->>A: BOM 없는 UTF-8 JSON / 음성 브리프 (<= 1 MiB)
```

<details>
<summary>v0.15.0 전체 모듈·명령·표준 보장 명세 (22개 영역)</summary>

| 모듈 / 명령 | 기능 | 핵심 표준 및 보장 |
|---|---|---|
| `voice answer` · `voice plan` · `voice score` | 검증된 단건 수량 투영, 남은 조회 예산 계산, 호출자 관측 결과 채점(선택형 추측 적중률 `speculative.hitRateBps`·끼어들기 `bargeInCount`) | 오프라인 JSON, Node.js와 Python 동일 픽스처 일치 |
| `lib/voice-session.mjs` · `python/agent_cli_voice.py` | Heartbeat 다중 슬롯 추측 프리페치 풀(`maxSpeculativeSlots` 1..8, singleflight 병합·LRU 퇴거), 비취소 백채널(`recordBackchannel`/`record_backchannel`), 렌더링 완료 접두사 확정(`commitRenderedPrefix`/`commit_rendered_prefix`), 바지인(`recordBargeIn`/`record_barge_in`), 세션 `stats()` | `arXiv:2610.26233`, `arXiv:2609.20995`; 턴당 조회 1회 + Node↔Python 패리티 |
| `python/voice_reader.py` | 단일 지속 TLS 연결을 쓰는 선택형 신뢰 호스트 전용 리더 | Operator 고정 수량 조회 1종, 자동 리다이렉트·재시도 없음, 공유 호출 예산 |
| `lib/key.mjs` · `key mint\|verify\|gitleaks` | 고정폭 **70바이트** 키(`<3B>_ro_(live\|test)_<8B-Crockford-Base32>_<43B-Base62><6B-CRC32>`), 0-I/O 오타·인접 치환 필터, O(1) 페퍼 `HMAC-SHA256` + `timingSafeEqual` + 지연 재해시, Gitleaks TOML 생성기 | NIST SP 800-63B-4 (`256.03 bits` 엔트로피), 단일 문자 오타 및 인접 치환 100% 0-I/O 거부 |
| `lib/cursor.mjs` · `cursor sign\|verify` | `key_id`, `route`, 정규화 `filter_hash`, `snapshot_cutoff_utc`, `exp`에 묶인 `HMAC-SHA256` Keyset 커서 | 엄격 커서 v2(모호한 JSON 거부, 키·경로·필터 결속); 구 v1 커서는 재시작 필요 |
| `lib/proxy.mjs` · `proxy` | Tier-1 로컬 자격 증명 주입 HTTP 프록시(루프백, Unix 소켓, Windows Named Pipe `\\.\pipe\...`; 선택형 `--socket-mode` UDS 권한 하드닝); 중복 싱글톤 스머글링 헤더 차단(`400 REQUEST_SMUGGLING_BLOCKED`), `Content-Disposition` 제거, `Host` 포트 범위 검증, 단일 DNS 다이얼 고정 `ssrfGuard`, `clientToken` 센티넬(407/403), `--audit-chain`, `redactEncodedSecrets`, RFC 9110 `304`/`204`, 선택형 런타임 중재(`taskPassportPolicy`, `delegationPolicy`, `capabilitySession`, `protocolGate`)·DSSE `actionReceiptSigner`·`sealCompletenessReceipt()` | 에이전트 샌드박스 내 원문 키 `0 B`, `sandbox-conformance` 브로커 계약·Step-Zero·ProtoGuard·Blame Laundering 방어, `GET`/`HEAD` 허용 목록, `no-store` 강제 |
| `lib/audit-chain.mjs` · `audit-log verify` | 변조 탐지 가능 SHA-256 해시 체인 JSONL, RFC 6962 Merkle 포함 증명, Ed25519 에포크 영수증(`pinned` vs `offered_unpinned` 신뢰 앵커 구분), 외부 게이트웨이 완전성 영수증(`signCompletenessReceipt`/`verifyCompletenessReceipt`), in-toto Statement v1·DSSE 봉투·RFC 3161 타임스탬프 앵커 필드 | 프록시 감사 로그 무결성 및 꼬리 절단·누락 오프라인 검증(`--file`/`--receipt`/`--public-key`) |
| `lib/policy-replay.mjs` · `audit-log replay` | 기록된 JSONL 감사 로그에 후보 메서드·경로·도구·할당량·출처(`agent_created` vs `pre_existing`)·사후 정리 정책을 오프라인 리플레이해 거부율(`bps`)·규칙별 마찰 리포트 산출 + MEDISLICE 역방향 인과 슬라이싱(`sliceCausalChain`)·Perron 고유벡터 가드 배치 순위(`rankGuardPlacement`) | 오프라인 회귀 시뮬레이션·사후 포렌식, 네트워크·실서비스 호출 0회 |
| `lib/pg.mjs` · `pg-sql --track a\|b` | 풀별 `createAgentTypes()`, `normalizePgTimestamptz`, `assertNoPgNulBytes()`(CVE-2026-142201), `PG_SESSION_RESET_SQL`(CVE-2026-126196), IntentGuard `validateReadOnlySqlRecovery()`, Track A(`PGC_USERSET` 7개 파라미터) vs Track B(전용 PG DDL) + 5종 DBA 사전 점검 SQL | PG 17/18 CI 라이브 DDL·권한 감사 검증; CVE-2026-14666/120154/85620/87911/126196/126197 방어 |
| `lib/scrubber.mjs` · `scrub` | 비가시 Unicode Tags(`U+E0000`–`U+E007F`), BiDi/Format(`\p{Cf}`), 제어 문자 제거; 이모지 변형 선택자 스머글링 탐지(`detectEmojiSmuggling`); 방관 구문 탐지(`detectDismissiveAsides`); LLM 이전 페이로드 볼트(`createPayloadVault`); Spotlighting 프레이밍(`delimit` / `datamark`); 원문·인코딩·BYOK 헤더 마스킹 및 64 KiB 업로드 전 시크릿 스니프(`sniffSecretBuffer`) | OWASP `ASI01`, Hines et al. (`arXiv:2403.14720`), `arXiv:2612.48035`, BioQ `[SEQ1]`·NextRxiv 64 KiB 사전 검사 |
| `lib/ratelimit.mjs` · `ratelimit build` | IETF `draft-ietf-httpapi-ratelimit-headers-12` (`a`/`w`/`c`/`RateLimit-Partition`)와 RFC 9110 `Retry-After`, `X-BioQ-Cache`, `X-RateLimit-Kind`·`classifyRateLimitError()`(`rate_limited_heavy`/`rate_limited_fanout`/`busy`/`529 overloaded`, AstroQ `signin_url`) 및 호스트별 지수 쿨다운 서킷 브레이커(`createUpstreamCircuitBreaker`) | 상호 운용 가능한 `429`/`529` 속도 조절 + 구 `r`/`t` 초안 헤더 탐지 |
| `lib/transport.mjs` · `lib/errors.mjs` | RFC 10095/9700 URL·비정규 IPv4/NAT64 SSRF 가드; 교차 출처 리다이렉트 인증 제거(`stripCrossOriginAuthOnRedirect`), 공개 리모트 URL 정화(`sanitizePublicRemoteUrl`), 로컬 미러 전용 `buildLocalOnlyParams()`; MCP `2026-07-28` 오프라인 OAuth 2.1 검증기; `sysexits` 8종 종료 코드(`410`/`416` → `DATAERR`) + RFC 9457, `formatCliError()`; `createPinnedLookup()`, `analyzeLexicalPath()`, `listenHardenedUnixSocket()` | fetch 전 미지원 플래그·오버라이드 IPv4·비안전 메타데이터·교차 출처 인증 유출 차단 |
| `lib/compact.mjs` · `lib/overview.mjs` | 읽기 최적화(`compactRow`/`clampPageSize`), 무손실 열 접기(`foldRepeatedRows`/`unfoldRepeatedRows`), 2단계 점진 공개 `buildTwoStageIndex()`, 첫 청크 선택 `rankFirstChunk()`, `buildOverviewResult()`, `verifyTotalsConsistency()`, `createCallBudget()`, 다중 패널 요약 `buildMultiPanelSummary()` | OWASP API4:2023; BioQ `/overlay` 부분 실패 허용·열 접기 토큰 절감; 의존성 0 |
| `lib/audit.mjs` · `lib/sarif.mjs` · `audit` | 53개 정적 보안 통제(`C01`–`C53`, v0.15.0 `C53` PG simple-query 스머글링·고정 `$tag$` `DO` 보간) + SARIF 2.1.0(OWASP Agentic 태그·시크릿/BYOK 마스킹·`verifySarifManifest()` 무음 드롭 검증) | 정상 픽스처 0건(미측정 통제 구분 표시); 불량 픽스처 53/53 통제 전부 탐지 |
| `lib/read-result.mjs` | 제한된 생성 CLI 결과 계약(v1/v2/v3 + 음성 빠른 경로), 3값 `epistemic_verdict`, `extractClaimReadiness()`(`reliability_verdict`/`applicability_domain`/`comparable_with`/`hypothesis` fail-closed), `verifyGroundedNumbers()`(단위/부호 정규화·강제 수리 금지 `abstain`), `extractProvenance()`(`mode_used`/`key_version`/`actor_kind`/`data_trust_notice`), `extractCacheHonesty()`(`X-BioQ-Cache`), `normalizeCatalogSnapshot()`(청크 합계 검증), `classifyServiceGate()`(`canary_ok`/`model_id`/`weights_sha256_prefix`/`build_sha256`), `classifyUpstreamFailure()`(`410`/`413`/`416`/`422`/`403 locked`), `extractEmptyHints()`, `buildDescribeCensus()`, `isObservationHandleStale()`, Batch-LRU `createObservationCache()`, `readBoundedSse()` | 호출당 1페이지, 1 MiB UTF-8 상한; BioQ/AstroQ/NextRxiv 인식론·수치 근거·관측 캐시 계약; [docs/read-result.md](docs/read-result.md) |
| `lib/voice.mjs` · `schema --compact` | 음성 에이전트 저지연 도우미: 24개 명령 압축 인덱스(< 4,096 B), 0-RTT 별칭/오타 해석, 로컬 사전 검증, ≤ 512 B 음성 브리프, 강제 데드라인, 원자 스냅샷 폴백 | 종단 간 1초는 **보장하지 않음**(업스트림/LLM/TTS는 외부 영역); CLI 구간만 상한·측정 |
| `lib/voice-daemon.mjs` (`agent-cli-kit/voice-daemon`) | 상주 루프백 IPC 음성 데몬: `startVoiceDaemon()`(RAM LRU, `127.0.0.1:0` + `X-Daemon-Token`, 선택형 하드닝 UDS `socketPath`), `queryVoiceDaemon()`, `createPrewarmController()`, `allocateTurnBudget()` | 실 루프백 IPC(N=50) RAM 적중 p95 `0.51 ms`(fresh) / `0.34 ms`(stale) |
| `lib/mcp-pin.mjs` · `mcp-pin sign\|verify\|scan\|capabilities\|collisions` | 오프라인 MCP 도구·프롬프트·리소스·지시문 및 구현 아티팩트 고정, 스킬 번들 `O_NOFOLLOW` 고정·복합 스캔(`scanSkillBundle`), 컬렉션 충돌·3호스트 하네스 평가(`scanSkillCollection`), 스캔 선행 핀 갱신(`scanGatedPinRefresh`), 정적 스캐너 `scanMcpSnapshot()`, ToolTweak 충돌 탐지, 유사문자 폴딩·유계 BFS `canonicalizeMultiPath()`·이모지 스머글링·방관 구문(`PROMPT_DISMISSIVE_ASIDE_BYPASS`), 경로 인자 권한 승격·`generateToolPolicy` | 러그풀·변조·스캔 발견·충돌 시 종료 코드 65; 네트워크 호출 없음 |
| `lib/dpop.mjs` · `dpop verify` | 선택형 RFC 9449 DPoP 증명(`ES256`/`EdDSA`/RFC 9864 `Ed25519`/런타임 감지 RFC 9964 `ML-DSA-65`), `detectDpopAlgorithms()`(`doctor` 보고), `allowedAlgorithms`, RFC 7638 EC/OKP/AKP 썸프린트, 재전송 캐시 | 오프라인 DPoP 생성·검증; Node 22에서 `ML-DSA-65` fail-closed 거부 |
| `lib/http-message-signature.mjs` · `lib/idempotency.mjs` · `lib/task-auth.mjs` | 선택형 RFC 9421 Ed25519 + Node 24+ ML-DSA-65/87 요청 서명 + RFC 9530 `Content-Digest`; `Idempotency-Key`·재시도 안전 계약·`buildDryRunConfirmContract()`(`pre_execution_check`); 태스크 패스포트·RFC 9396 RAR(`may_act`/`forbidBatchTokenAtRs`), `Agent-Delegation` 체인, 권한 에포크 취소 폐쇄(`createAuthorityEpochRegistry`, `CLOSED|PARTIAL|UNKNOWN`), ProtoGuard FSM(`createProtocolGate`), CapFlow `createCapabilitySession()`(킬 스위치 `kill()` 포함)·`quarantineAgentMessage()`, `act` 체인 | 라이브러리 헬퍼 전용; 미지원 런타임(Node 22)에서 ML-DSA fail-closed 거부 |
| `lib/scaffold.mjs` · `scaffold` | 시작용 읽기 전용 CLI, API 미들웨어, Track A/B SQL, `.gitleaks.toml` 생성; 선택형 `--plugin-manifests` 및 `--include-installer`(강화 `scripts/install-cli.sh` 문법/64-hex SHA-256/원자 교체, `scripts/run-landlock.sh`, `buildChildSafeEnv` 포함 `cli/config-store.mjs`) | 런타임 검증용 스타터(53개 통제 0건 통과) |

</details>

## 70바이트 통합 키 형식

```text
agk_ro_live_7K4M2Q9P_iaoGin5eh273FhlUeDSgoNmNEenBBoYUzHJMxwgsgJS19n66C
|__________||______| |_________________________________________||____|
 12B prefix  8B keyId              43B Base62 secret            6B CRC32
  (0..11)    (12..19)  _(20)            (21..63)                (64..69)
```

- **8바이트 공개 `key_id`를 포함하는 이유:** 기본 키 `O(1)` 조회로 해당 행의 `pepper_version`을 즉시 읽으므로 **페퍼 순환에 추가 DB 쿼리가 0회**이며, 감사 로그와 SIEM 경보가 비밀 바이트를 기록하지 않고도 유출 키를 추적할 수 있습니다.
- **CRC32는 MAC이 아닙니다:** 오프라인 `0`-I/O 오타·인접 치환 차단과 시크릿 스캐너 오탐 필터로만 쓰입니다. 서버 인증은 반드시 `crypto.timingSafeEqual`을 사용하는 페퍼 기반 `HMAC-SHA256(pepper, full_token)`으로 검증합니다.

## 음성 지연과 상주 데몬

<!-- md-viz:start:voice-latency -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/voice-latency-dark.svg">
  <img src="docs/art/voice-latency.svg" width="640" alt="상주 음성 데몬 RAM 적중은 서브프로세스보다 p95 지연이 99% 짧다. 합성 2,500 ms 느린 업스트림 기준 로컬 p95 (ms, 짧을수록 좋음). v0.6.0 --budget-ms 500: 501.8 ms (N=15); v0.8.0 캐시 미스 (250 ms): 252.6 ms (504); v0.7.0 서브프로세스 스냅샷: 51.9 ms; v0.8.0 데몬 Fresh 적중: 0.51 ms; v0.8.0 데몬 Stale 적중: 0.34 ms">
</picture>
<!-- md-viz:end:voice-latency -->

> [!IMPORTANT]
> 종단 간 1초 응답은 CLI 라이브러리가 **보장할 수 없습니다**. CLI는 로컬 명령 해석·검증, `--budget-ms` 강제 데드라인, 스냅샷 폴백, 상주 데몬 RAM 캐시 구간만 통제합니다. 업스트림 네트워크·DB RTT, LLM 추론, TTS 합성은 외부 구간이며 `allocateTurnBudget()`은 `rttMs + llmMs + ttsMs >= totalMs`일 때 `slaMet: false`와 `cliCanFix: false`를 그대로 보고합니다.

### 음성 에이전트 빠른 경로 (선택 기능)

```sh
# 음성 모드 조회: <=512 B 브리프 1줄, 강제 데드라인, 오래된 스냅샷 폴백
# 권장 음성 예산은 250 ms (타이머 시작 전 Node 기동에 약 50 ms 소요)
my-read-cli work-orders list --fields id,status --voice --budget-ms 250 --snapshot-file ~/.cache/wo.json
# {"ok":true,"contract":"agent-cli-kit/voice/brief/v1","headline":"work-orders list: 25 items","text":"work-orders list: 25 items","metrics":[...],"status":"ok","asOf":null,"stale":false,"ageSec":0,"truncated":false}

# 즉시 응답: 사용 가능한 스냅샷이 있으면 업스트림 호출 0회로 즉시 반환
my-read-cli work-orders list --fields id,status --voice --prefer-snapshot --snapshot-file ~/.cache/wo.json

# 네트워크 호출과 쿼터 소모 없이 인자만 로컬 사전 검증
my-read-cli work-orders list --fields id,status --preflight-only
```

업스트림이 예산 안에 응답하면 최신 브리프를 돌려줍니다. 예산을 넘기면 요청을 중단하고 동일 요청 URL의 직전 스냅샷을 `~50 ms + budget` 시점에 `stale: true`, `ageSec`, `refreshRecommended: true`와 함께 반환합니다(사용 가능한 스냅샷이 없으면 종료 코드 `75` `DEADLINE_EXCEEDED`). `--prefer-snapshot`은 사용 가능한 스냅샷이 있을 때 업스트림 대기를 건너뛰어 N=15 기준 실측 p95 `39.6 ms`(fresh) / `39.3 ms`(stale), 업스트림 호출 0회를 기록합니다.

### 상주 루프백 음성 데몬 (선택 기능, `v0.8.0`)

```js
import { startVoiceDaemon, queryVoiceDaemon, createPrewarmController, allocateTurnBudget } from 'agent-cli-kit/voice-daemon';

const daemon = await startVoiceDaemon({
  upstream: async (key, { signal }) => fetchReadPayload(key, { signal }), // 미스 시 1회 호출, 250 ms 강제 마감
  deadlineMs: 250,       // RECOMMENDED_VOICE_BUDGET_MS
  freshSec: 60,          // RAM 최신 TTL
  maxStaleSec: 3600,     // stale-while-revalidate 허용 창
});

const prewarm = createPrewarmController({ daemon, keys: ['work-orders list'], intervalMs: 45_000 });
prewarm.start(); // 음성 턴 바깥에서 백그라운드 예열; prewarm.stop()으로 타이머 해제

const brief = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'work-orders list' });
const budget = allocateTurnBudget({ totalMs: 1000, cliMs: 1, rttMs: 40, llmMs: 350, ttsMs: 180 });
// { slaMet: true, remainingMs: 429, exceededStage: null, recommendedCliBudgetMs: 430, cliCanFix: false, ... }
```

데몬은 `127.0.0.1:0`에만 바인딩하고 모든 엔드포인트(`GET /v1/brief?key=…`, `GET /health`, `POST /shutdown`)에서 `X-Daemon-Token`을 요구합니다. 제한된 RAM LRU 캐시(256개 항목 / 4 MiB / `freshSec` 60초 / `maxStaleSec` 3,600초)에서 `formatVoiceBrief()` JSON을 반환하며, 캐시 미스가 마감 시간을 넘기면 구조화된 `504 DEADLINE_EXCEEDED`를 응답합니다.

<details>
<summary>전체 벤치마크 측정표 (읽기 최적화 · 음성 지연 · 상주 데몬 · 단건 수량 루프백)</summary>

- **상주 데몬 루프백 IPC (`scripts/bench-voice-daemon.mjs`, N=50, 느린 2,500 ms 모의 업스트림, Node 24.24.0 Linux):**
  - Fresh 적중: p50 `0.30 ms` · p95 **0.51 ms** · p99 `0.61 ms` · max `0.68 ms` (업스트림 호출 0, 차단 0)
  - Stale 적중 + singleflight 갱신: p50 `0.24 ms` · p95 **0.34 ms** · p99 `0.77 ms` · max `1.10 ms` (50회 적중 동안 백그라운드 갱신 1회, 차단 0)
  - 캐시 미스 + 250 ms 데드라인: p50 `251.8 ms` · p95 `252.6 ms` (50/50 `504 DEADLINE_EXCEEDED`)
  - 비교군 `v0.7.0` 서브프로세스 `--prefer-snapshot`: p50 `48.5 ms` · p95 **51.9 ms** (50/50 종료 코드 0)
  - 토큰 유출(전체 응답 + `/health`): **0건**
- **단건 수량 루프백 (`scripts/bench-voice-answer.mjs`, N=100, Windows Node 24.22.1):** 중앙값 `0.707 ms`, p95 `1.310 ms`, 예열 1회, 표본 중 원본 조회 0회 (호출자 오디오 미측정)
- **음성 빠른 경로 (`scripts/bench-voice-latency.mjs`, 합성 오프라인):** `schema --compact` `6,700 B → 2,816 B` (−58.0%), 25행 응답 `3,401 B → 344 B` (−89.9%), `--budget-ms 500` + 스냅샷 `501.8 ms` vs `2,503.6 ms`
- **읽기 최적화 (`scripts/bench-read-optimization.mjs`, 합성 오프라인):** 4그룹 브리핑 호출 `8 → 1회`, 페이로드 `10,820 B → 1,538 B`; 요약 `--no-detail --summary` `3,767 B → 165 B`

</details>

> [!TIP]
> **Windows PowerShell 5.1 사용 팁:** 구조화되거나 민감한 JSON 입력은 인라인 따옴표 대신 `--params-file <path>` 또는 `--params-stdin`으로 전달하십시오. `--api-key`와 `--token` CLI 플래그는 의도적으로 종료 코드 `64`로 차단되며, `agent-cli-kit`은 항상 BOM 없는 UTF-8 JSON을 `stdout`으로 출력합니다.

## AI 코딩 에이전트 플러그인 설치

이 저장소는 3개 호스트용 플러그인 매니페스트와 공유 스킬(`skills/agent-cli-kit/SKILL.md`)을 함께 배포합니다.

| 호스트 | 설치 경로 · 매니페스트 |
|---|---|
| **Antigravity** | `~/.gemini/config/plugins/agent-cli-kit` (Windows: `%USERPROFILE%\.gemini\config\plugins\agent-cli-kit`)에 복사 또는 클론 · 매니페스트 `plugin.json` |
| **Claude Code** | 로컬 마켓플레이스 `.claude-plugin/marketplace.json`에서 설치 · 플러그인 `.claude-plugin/plugin.json` |
| **Codex** | `.agents/plugins/marketplace.json`으로 설치 · 플러그인 `.codex-plugin/plugin.json` |

## 저장소 구조

<!-- md-viz:start:repo-tree -->
<details><summary>저장소 디렉터리 구조 (2단계)</summary>

```text
cli-kit/
├── .agents/         ← Codex 플러그인 마켓플레이스 매니페스트
│   └── plugins/
├── .claude-plugin/  ← Claude Code 플러그인·마켓플레이스 매니페스트
│   ├── marketplace.json
│   └── plugin.json
├── .codex-plugin/   ← Codex 플러그인 매니페스트
│   └── plugin.json
├── .github/         ← CI 검증(verify.yml) 및 자동 릴리스(release.yml) 워크플로
│   └── workflows/
├── assets/          ← 플러그인 로고 SVG
│   └── logo.svg
├── bin/             ← 24개 하위 명령을 제공하는 무의존 JSON CLI 진입점
│   └── agent-cli-kit.mjs
├── docs/            ← 53개 통제·종료 코드·음성 계약·릴리스 노트 및 시각화 SVG
│   ├── art/         ← README용 라이트·다크 대응 md-viz SVG
│   ├── releases/    ← 버전별 릴리스 노트 (v0.1.0–v0.15.0)
│   ├── architecture.svg
│   ├── controls.md
│   ├── exit-codes.md
│   ├── migration-v0.2.0.md
│   ├── read-result.md
│   ├── references.md
│   ├── releasing.md
│   ├── voice-agent.md
│   └── voice-answers.md
├── examples/        ← 정상/불량 감사 픽스처 및 오프라인 음성 JSON 픽스처
│   ├── bad-service/
│   ├── good-service/
│   └── voice/
├── lib/             ← 27개 진입점으로 export되는 무의존 Node.js 핵심 모듈
│   ├── audit-chain.mjs
│   ├── audit.mjs
│   ├── compact.mjs
│   ├── cursor.mjs
│   ├── dpop.mjs
│   ├── errors.mjs
│   ├── http-message-signature.mjs
│   ├── idempotency.mjs
│   ├── index.mjs
│   ├── key.mjs
│   ├── mcp-pin.mjs
│   ├── overview.mjs
│   ├── pg.mjs
│   ├── plugin-manifest.mjs
│   ├── policy-replay.mjs
│   ├── proxy.mjs
│   ├── ratelimit.mjs
│   ├── read-result.mjs
│   ├── sarif.mjs
│   ├── scaffold.mjs
│   ├── scrubber.mjs
│   ├── task-auth.mjs
│   ├── transport.mjs
│   ├── voice-answer.mjs
│   ├── voice-daemon.mjs
│   ├── voice-session.mjs
│   └── voice.mjs
├── python/          ← Python 3.12 표준 라이브러리 음성 응답기·신뢰 호스트 리더·교차 테스트
│   ├── agent_cli_voice.py
│   ├── test_voice.py
│   └── voice_reader.py
├── scripts/         ← 테스트 매니페스트·문서-코드 일치 검사·벤치마크·결정적 ZIP 빌더
│   ├── bench-read-optimization.mjs
│   ├── bench-voice-answer.mjs
│   ├── bench-voice-daemon.mjs
│   ├── bench-voice-latency.mjs
│   ├── build-release.mjs
│   ├── check-manifest.mjs
│   ├── check-parity.mjs
│   └── verify-pg-fixture.mjs
├── skills/          ← 3개 호스트 공통 Agent Skills 정의 (SKILL.md)
│   └── agent-cli-kit/
├── test/            ← Node 내장 테스트 러너 기반 전체 단위·계약 테스트 스위트 (26개 파일)
│   ├── audit-evidence.test.mjs
│   ├── audit.test.mjs
│   ├── cli.test.mjs
│   ├── cursor.test.mjs
│   ├── key.test.mjs
│   ├── pg.test.mjs
│   ├── plugin-manifest.test.mjs
│   ├── proxy.test.mjs
│   ├── read-result.test.mjs
│   ├── sarif.test.mjs
│   ├── scrubber-ratelimit-transport.test.mjs
│   ├── v040-audit.test.mjs
│   ├── v040-mcp-pin-signature.test.mjs
│   ├── v040-proxy-transport.test.mjs
│   ├── v040-read-result.test.mjs
│   ├── v050-read-optimization.test.mjs
│   ├── v060-voice-fast-path.test.mjs
│   ├── v061-proxy-and-instant-reply.test.mjs
│   ├── v080-voice-daemon.test.mjs
│   ├── v090-voice-answer.test.mjs
│   ├── v090-voice-daemon.test.mjs
│   ├── v0100-date-basis.test.mjs
│   ├── v0110-security-and-contracts.test.mjs
│   ├── v0120-pg-mcp-contracts-voice.test.mjs
│   ├── v0130-cli-runtime-evidence.test.mjs
│   └── v0140-runtime-mpc-replay-contracts.test.mjs
├── .gitattributes
├── .gitignore
├── CHANGELOG.md     ← 버전별 변경 이력
├── LICENSE
├── llms.txt         ← AI 에이전트용 요약 인덱스
├── package.json     ← 패키지 메타데이터 및 27개 서브패스 exports (의존성 0)
├── plugin.json      ← Antigravity 플러그인 매니페스트
├── README.en.md
├── README.md
└── SECURITY.md      ← 보안 제보 절차 및 정직한 적용 범위 한계
```

</details>
<!-- md-viz:end:repo-tree -->

## 문서

- [52개 보안·설계 통제 (`C01`–`C52`)](docs/controls.md)
- [음성 에이전트 저지연 계약 (`agent-cli-kit/voice/v1`)](docs/voice-agent.md)
- [음성 수량 응답·Heartbeat 추측 풀·호출자 타이밍 (`v0.9.0`–`v0.12.0`)](docs/voice-answers.md)
- [읽기 결과 계약 (`v1`→`v3`) 및 읽기 최적화 도우미](docs/read-result.md)
- [종료 코드 (`sysexits`) 및 RFC 9457 오류 계약](docs/exit-codes.md)
- [표준·벤치마크·CVE 1차 근거 목록](docs/references.md)
- [보안 정책과 정직한 적용 범위 한계](SECURITY.md)
- [v0.2.0 마이그레이션과 결과 계약](docs/migration-v0.2.0.md)
- [릴리스 절차](docs/releasing.md)
- [변경 이력](CHANGELOG.md)

## 정직한 적용 범위 한계

1. **정적 분석 vs 런타임 검증:** `agent-cli-kit audit`은 52개 명시 패턴으로 소스 텍스트를 검사하고 정확한 `scanned_files` / `skipped_files`를 보고합니다. 근거가 불완전할 때 발견 0건은 합격이 아닙니다. 감사기는 실제 DB나 리버스 프록시에 접속하지 않으므로, `SECURITY DEFINER` `proconfig`·확장 통계·TLS PQC·RLS 정책·`pg_read_server_files`/`pg_execute_server_program` 역할 권한 확인에는 `SEARCH_PATH_AUDIT_SQL`·`PG_STATS_EXT_AUDIT_SQL`·`PG_TLS_PQC_AUDIT_SQL`·`RLS_POLICY_AUDIT_SQL`·`PG_PRIVILEGE_AUDIT_SQL`을 실행하고 실제 PostgreSQL 역할 시험, `EXPLAIN ANALYZE` 인덱스 점검, Ingress `Authorization: Bearer` 전달 확인을 병행해야 합니다. `C34`–`C52`은 어휘·정적 휴리스틱이며 실호출량·실타임아웃·런타임 DB 상태·실제 컨테이너/커널 샌드박스 강제를 측정하지 않습니다. 프록시 `ssrfGuard`는 비정규 IPv4(8진/16진/정수/축약)·RFC 8215 NAT64를 거부하고 단일 DNS 조회 결과를 검증된 IP로 직접 다이얼 고정(`Host`/TLS SNI 유지)하여 DNS 리바인딩 TOCTOU를 차단하지만, 업스트림 애플리케이션 내부의 2차 SSRF까지 막지는 못합니다. `scrubUntrustedResponses`와 `scanMcpSnapshot`은 정적 휴리스틱·비가시 문자 제거 계층이므로 완전한 프롬프트 인젝션 방어가 아닙니다.
2. **읽기 최적화 범위:** `overview` 엔드포인트, 서버 측 `view`/`sort`/`scope` 필터, 적재 일자 필드는 배포 측 책임입니다. 이 툴킷은 제한된 계약, 입력 검증, 총계 일관성 검증, 선택형 단일 파일 ETag/304 캐시만 제공하며 자동 페이지 순회나 공유 HTTP 캐시(`RFC 9111`은 로드맵)를 대체하지 않습니다.
3. **관리형 PostgreSQL Track A 트레이드오프:** 관리형 DB가 `CREATE ROLE`과 `PGC_SUSET` 파라미터(`temp_file_limit`)를 허용하지 않을 때 Track A는 연결·트랜잭션마다 안전한 `PGC_USERSET` 7종(`work_mem=4MB`, `statement_timeout=3000ms`, `default_transaction_read_only=on` 등)을 적용하고 `agent_auth`/`agent_audit`을 별도 인증 DB로 분리합니다. 세션 수준 읽기 전용 플래그는 애플리케이션 무결성에 의존하므로 역할 생성이 가능하거나 전용 PostgreSQL이 준비되면 Track B로 승격하십시오.
4. **Track B 역할 범위:** DB 관리자가 별도 인증 로그인을 범위에 매핑해야 합니다. 독립 테넌트 격리에 공용 DB 로그인을 쓰거나 클라이언트가 설정한 커스텀 세션 변수를 인가 출처로 취급하지 마십시오. 실제 부여 권한, RLS 정책, 배포별 함수를 직접 검증해야 합니다.
5. **키 체크섬 vs 인증:** CRC32는 오프라인 오타·스캐너 오탐 필터일 뿐이며, 인증은 항상 서버 측 페퍼 기반 `HMAC-SHA256`과 `crypto.timingSafeEqual`이 필요합니다.
6. **음성 에이전트 지연 범위:** 종단 간 1초 응답 시간은 **보장되지 않습니다**. `lib/voice.mjs`는 CLI가 통제하는 단계인 로컬 명령 해석·검증(< 5 ms 목표), 강제 `--budget-ms` 데드라인(기본 500 ms, 타이머 전 Node 기동 약 50 ms를 고려한 권장 250 ms; 업스트림이 abort 신호를 무시해도 중단), ≤ 512바이트 음성 브리프, 사용 가능한 스냅샷에서 업스트림 호출 0회로 답하는 `--prefer-snapshot`, 요청 키별 로컬 스냅샷 폴백(`stale: true`, `ageSec`)만 제한·측정합니다. `lib/voice-daemon.mjs`는 조회 경로에서 Node 기동 비용을 제거(루프백 IPC RAM 적중 p95 ≤ 5 ms 목표, N=50 실측 fresh 0.51 ms / stale 0.34 ms)하고 stale-while-revalidate singleflight 사전 예열로 갱신 비용을 음성 턴 바깥으로 옮기지만, 여전히 CLI 계층만 제한합니다. 업스트림 네트워크·DB RTT, LLM 추론, TTS 합성은 외부 영역이며 `allocateTurnBudget()`에 호출자가 입력할 때 외부 단계만으로 1,000 ms 이상이면 `slaMet: false` / `cliCanFix: false`를 정직하게 보고합니다. 데몬은 세션별 CSPRNG 토큰이 필요한 루프백 전용(`127.0.0.1:0`)이며 호스트 간 공유 캐시가 아니고, 제한된 RAM 캐시(256개 항목 / 4 MiB / TTL)는 프로세스 종료 시 사라집니다. `--snapshot-file` 쓰기는 비치명적 단일 파일 저장이며, `resolveCommandAlias`/`validateCommandArgs`는 휴리스틱이므로 서버 측 파서가 최종 권위를 유지합니다.

## 라이선스

[MIT](LICENSE) — © 2026 Technoetic
