# Pyx: 결정론적 PostgreSQL 와이어 프로토콜 프록시 & 쿼리 게이트키퍼

[English](README.md) · [라이선스](LICENSE)

Pyx는 순수 Go 표준 라이브러리만으로 PostgreSQL 3.0 프론트엔드/백엔드 와이어 프로토콜을 구현한 제로 의존성 TCP 프록시입니다. 애플리케이션 서비스와 PostgreSQL 데이터베이스 인스턴스 사이에 투명하게 위치하여 단순 쿼리(`Q`)와 확장 쿼리(`P`/`B`/`D`/`E`/`C`/`S`) 트래픽을 와이어 레벨에서 검사하고, 위험한 DDL, 테이블 리라이트, 대규모 변경 쿼리가 데이터베이스 엔진에 도달하기 전에 선제적으로 차단합니다.

## 아키텍처 개요

```
애플리케이션 / 서비스
        |  PostgreSQL 3.0 와이어 프로토콜 ('Q', 'P', 'B', 'D', 'E', 'C', 'S')
        v
+-------------------------------------------------------------------+
| Pyx 와이어 게이트키퍼 (:5433)                                     |
|                                                                   |
| 1. 양방향 와이어 프레이밍 및 핸드셰이크                           |
|    - SSLRequest / GSSENCRequest / CancelRequest 처리              |
|    - 확장 쿼리 프로토콜 상태 머신 (Parse/Bind/Execute/Close/Sync) |
|    - Prepared Statement 및 세션 lock_timeout 상태 추적            |
|                                                                   |
| 2. SQL 인식 렉서 및 정책 게이트키퍼                               |
|    - 주석(--, 중첩 /* */), 문자열 및 $tag$ 리터럴 오탐 제거       |
|    - lock_timeout 미설정 / 0 / 상한 초과 테이블 락 DDL 차단       |
|    - 전체 테이블 리라이트 DDL (ALTER COLUMN TYPE, volatile DEFAULT)|
|    - CONCURRENTLY 없는 인덱스 생성/삭제 및 VACUUM (FULL) 차단     |
|    - WHERE 누락 및 항진(1=1, TRUE) UPDATE / DELETE / MERGE 차단   |
|    - DROP DATABASE / DROP SCHEMA CASCADE 차단                     |
|    - COPY ... PROGRAM 및 서버 파일 COPY 정책                      |
|                                                                   |
| 3. 정책 집행 및 텔레메트리                                        |
|    - Strict 모드: 네이티브 ErrorResponse('E') 합성 및 Sync 복구   |
|    - Audit 모드: 패킷 전달 및 구조화된 NDJSON 감사 로그 출력      |
|    - 실시간 /metrics JSON 엔드포인트 및 지연시간 백분위수 측정    |
+-------------------------------------------------------------------+
        |  안전한 쿼리만 통과 (Strict 모드)
        v
PostgreSQL 데이터베이스 인스턴스 (:5432)
```

## 트랜잭션 단위 `lock_timeout` 추적 (0.4.0)

Pyx는 PostgreSQL과 같은 범위로 `lock_timeout`을 추적합니다. `SET LOCAL`은 트랜잭션이 끝날 때까지 유지되고, `ROLLBACK`/`ABORT`는 트랜잭션 안에서 실행한 모든 `SET`을 되돌리며, `ROLLBACK TO SAVEPOINT`는 세이브포인트 이후의 `SET`만 되돌립니다. 이미 실패한 트랜잭션의 `COMMIT`은 롤백으로 처리합니다. `set_config('lock_timeout', ...)`도 같은 방식으로 추적합니다.

`BEGIN` 없이 여러 문장을 담은 단순 쿼리는 하나의 암묵적 트랜잭션으로 실행되며(0.5.0), Pyx도 이를 그대로 모델링합니다. 그 안의 `ROLLBACK`/`ABORT`는 앞선 `SET`을 되돌리고(`SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE ...`은 차단), `COMMIT`은 `SET LOCAL`을 끝내며, 메시지 중간의 `BEGIN`은 앞선 문장들을 자신의 블록에 포함시킵니다.

확장 프로토콜(`Parse`/`Bind`/`Execute`, pgx·JDBC·libpq 파이프라인)도 같습니다(0.6.0). `BEGIN` 밖에서 다음 `Sync`까지 실행된 문장은 하나의 암묵적 트랜잭션이므로, 그 안의 `ROLLBACK`은 앞서 실행한 `SET`을 되돌리고 `COMMIT`은 유지하며, `SET LOCAL`은 `Sync`까지 유효하고, `BEGIN`은 앞선 문장들을 자신의 블록에 포함시킵니다.

서버가 오류를 보내면 Pyx는 그 전에 완료된 문장 수를 세어 실패한 문장 직전까지 다시 적용합니다. 암묵적 트랜잭션은 시작 시점(또는 마지막 `COMMIT`)으로 롤백되고, 명시적 블록은 `ROLLBACK`까지 실패 상태로 남습니다. 그 뒤에 파이프라인으로 보낸 메시지는 그 위에 다시 적용합니다. 이 동작은 모두 종단 간 테스트에서 PostgreSQL 16·17과 대조합니다.

준비된 문장은 `Parse`와 `Bind`에서 검사하고, `Bind` 이후 실행된 문장이 세션을 바꿨다면(`SET lock_timeout = 0` 등) `Execute`에서 한 번 더 검사합니다. 서버에서 아직 실행 중인 작업 뒤에 놓인 메시지를 거부할 때는 응답 순서를 지키도록 해당 `ReadyForQuery` 직전에 오류를 보냅니다.

## MERGE와 COPY 검사 (0.5.0)

- `MERGE ... WHEN MATCHED THEN DELETE/UPDATE`는 `ON`이 항진이고 `AND` 필터가 없으면, `WHEN NOT MATCHED BY SOURCE THEN DELETE/UPDATE`는 `ON`이 항상 거짓이면 `UNQUALIFIED_BULK_MUTATION`으로 차단합니다. CTE 안, `WITH ... MERGE`, `EXPLAIN ANALYZE`, `PREPARE ... AS`에서도 같습니다.
- `COPY ... FROM/TO PROGRAM`은 `COPY_PROGRAM`(기본 `deny`, `PANIC`), 서버 파일 COPY는 `COPY_SERVER_FILE`(기본 `warn`, `WARNING`)로 보고합니다. 정책 키 `copy_program`/`copy_server_file`과 플래그 `--copy-program`/`--copy-server-file`에 `deny`·`warn`·`allow`를 지정합니다. `COPY (DELETE ... RETURNING *) TO STDOUT` 같은 쿼리도 검사합니다.
- 허용된 `COPY ... FROM STDIN`/`TO STDOUT`의 CopyIn/CopyOut 하위 프로토콜은 그대로 통과합니다.

## FunctionCall 허용 목록 (0.7.0)

레거시 `FunctionCall` 메시지(`'F'`)는 SQL 없이 OID로 함수를 실행하므로 Pyx가 검사할 수 없습니다. 0.7.0 이전에는 `set_config('lock_timeout', '0', false)`를 `FunctionCall`로 호출하면 Pyx가 `SET`을 보지 못한 채 서버의 `lock_timeout`이 바뀌었습니다. 0.7.0부터 Pyx는 libpq와 드라이버가 이 방식으로 호출하는 대용량 객체 함수(`pg_catalog.lo_open`, `lo_close`, `loread`, `lowrite`, `lo_lseek`, `lo_lseek64`, `lo_creat`, `lo_create`, `lo_tell`, `lo_tell64`, `lo_truncate`, `lo_truncate64`, `lo_unlink`)와 정책에 지정한 함수만 전달합니다. 그 밖의 `FunctionCall`, 잘못된 형식의 메시지, 알 수 없는 OID는 엄격·감사 모드 모두에서 `ERROR` SQLSTATE `42501`로 거부하고, 로그와 감사 기록(`"protocol_msg": "FunctionCall"`, `BLOCK`)에 남기며 `/metrics`에 `FUNCTION_CALL_DENIED`로 집계합니다. SQL로 쓰는 대용량 객체(pgx `LargeObjects`, `SELECT lo_open(...)`)는 일반 쿼리이므로 영향이 없습니다.

OID는 서버에서 직접 알아냅니다. 연결의 첫 `FunctionCall`에서 허용 목록의 이름으로 `pg_catalog.pg_proc`(`pg_namespace` 조인)를 조회하고(연결당 한 번, 이미 대기 중인 작업 뒤에서 실행하며 응답은 클라이언트에 보내지 않음), 이후 각 호출의 OID를 서버가 알려준 스키마·이름과 대조합니다. OID를 하드코딩하지 않는 이유: 내장 대용량 객체 함수의 OID는 PostgreSQL 16과 17에서 같지만 libpq도 이름으로 조회하며, 정책으로 추가한 함수의 OID는 데이터베이스마다 다릅니다. 조회가 실패하면(이미 중단된 트랜잭션 안 등) 호출을 거부하고 다음 `FunctionCall`에서 다시 조회합니다. 조회 전에 `Sync`로 끝나지 않은 확장 쿼리 배치 안에서 보낸 `FunctionCall`은 거부합니다.

정책 키 `allow_function_calls` 또는 `--allow-function-call`(쉼표로 구분, 정책 파일 목록에 추가)로 함수를 더 허용할 수 있습니다. 항목은 `schema.name` 또는 모든 스키마에서 그 이름과 일치하는 `name`이며, 따옴표 없는 식별자만 허용합니다. 허용한 함수가 하는 일은 Pyx가 검사하지 않습니다.

## DO 블록과 한계

PL/pgSQL `DO` 블록 안의 문장도 같은 규칙으로 하나씩 검사하며, 모든 분기가 실행된다고 가정합니다. `EXECUTE '...'` 리터럴도 검사하지만, 실행 시점에 만들어지는 텍스트(`||`, `format()`)는 리터럴에 보이는 DDL만 검사합니다.

접속 시 지정한 `lock_timeout`(시작 파라미터 또는 `options=-c lock_timeout=2s`)은 설정된 것으로 인정하며, `RESET`, `SET ... TO DEFAULT`, `DISCARD ALL`은 그 값으로 돌아갑니다. PostgreSQL은 밀리초 정수로 저장하므로 `'100us'`는 0(제한 없음)입니다. Pyx가 값을 읽을 수 없으면(`set_config('lock_timeout', $1, false)`) 제한이 없다고 가정합니다.

Pyx는 실수를 막는 도구이며, 우회하려는 사람에 대한 보안 경계가 아닙니다. 함수·프로시저·트리거·룰이 실행하는 내용과 실행 시점에 만든 SQL은 보지 못하고, `standard_conforming_strings = on`(기본값)을 가정합니다.

## 시간 제한과 장애 처리

- 클라이언트는 60초 안에 로그인해야 하며, 올바른 시작 패킷을 받은 뒤에만 백엔드에 연결합니다.
- 파일 디스크립터가 부족하면 멈추지 않고 재시도합니다. 내부 오류는 해당 연결만 닫습니다.
- 감사 기록을 쓰지 못하면 로그를 남기고 `/metrics`의 `audit_write_errors`에 집계합니다. `--report-json` 파일은 원자적으로 교체합니다.
- SIGINT/SIGTERM을 받으면 실행 중인 쿼리를 기다리지 않고 모든 연결을 닫습니다.
- 정책 파일의 알 수 없는 키와 규칙 이름은 오류입니다.

## 메시지 크기 제한 (0.5.0)

- `AuthenticationOk` 이전의 클라이언트 메시지는 64 KiB를 넘으면 SQLSTATE `08P01`로 거부합니다. 로그인 후 클라이언트 메시지 상한은 64 MB이며, `CopyData`만 PostgreSQL과 같은 1 GiB까지 허용합니다. 64 KiB를 넘는 `CopyData`는 버퍼링하지 않고 서버로 스트리밍합니다(0.6.0): 60 MB 메시지 하나에 122 MB를 할당하던 것이 65 KiB로 줄었고, 연결을 끊던 80 MB 메시지는 76 KiB로 통과합니다.
- 백엔드에서 클라이언트로 가는 메시지 상한은 `--max-backend-message`(기본 `1GiB`)이며, 64 KiB를 넘는 `DataRow`·`CopyData`는 버퍼링하지 않고 스트리밍합니다.

## 로그인 검사 (0.3.0)

- 중복 키, 빈 `user`, 63바이트를 넘는 `user`·`database`, 이름의 제어 문자, 잘못된 형식의 시작 패킷은 백엔드로 보내지 않고 SQLSTATE `08P01`로 거부합니다.
- 백엔드가 `AuthenticationOk`를 보내기 전에는 인증 응답과 `Terminate`만 전달하고, 나머지는 SQLSTATE `28000`으로 거부합니다.

## 듀얼 운영 프로시저

### 1. 엄격 차단 모드 (`--mode strict`)
- 단순 쿼리와 확장 쿼리(Prepared Statement) 모두에서 정책 위반 쿼리를 즉시 차단하고 네이티브 `ErrorResponse`를 반환합니다.
- 확장 쿼리 차단 시 후속 `Bind`/`Describe`/`Execute` 패킷을 `Sync`까지 안전하게 흡수하여 백엔드와 클라이언트 간 프로토콜 동기화를 유지합니다.

### 2. 감사 모드 (`--mode audit`)
- 모든 쿼리를 백엔드 PostgreSQL로 전달하면서 위험 쿼리 감지 내역과 지연시간 메트릭을 집계하고 `--audit-log`로 NDJSON 감사 로그를 기록합니다.

## 설치 및 빌드

Go 1.23 이상이 필요합니다:

```bash
git clone https://github.com/omakasekim/Pyx.git
cd Pyx
go build -o bin/pyx ./cmd/pyx
```

## CLI 사용법

```bash
# 엄격 차단 모드 + NDJSON 감사 로그 + HTTP 메트릭 엔드포인트 실행
./bin/pyx \
  --listen :5433 \
  --target localhost:5432 \
  --mode strict \
  --max-lock-timeout 5s \
  --audit-log pyx-audit.ndjson \
  --metrics-addr 127.0.0.1:9090 \
  --report-json pyx-summary.json

# 단일 SQL 쿼리 사전 검증
./bin/pyx --inspect "ALTER TABLE users ADD COLUMN age integer;"

# 마이그레이션 SQL 파일 JSON 리포트 출력
./bin/pyx --inspect-file migration.sql --policy policy.json --format json
```

## 검증

```bash
go vet ./...
go test -v -race -cover ./...
go test -run '^$' -bench . -benchmem ./pkg/gatekeeper
go test -run '^$' -fuzz FuzzInspect -fuzztime 60s ./pkg/gatekeeper
go test -run '^$' -fuzz FuzzReadPacket -fuzztime 30s ./pkg/protocol
go test -run '^$' -fuzz FuzzReadHeaderBody -fuzztime 30s ./pkg/protocol
go test -run '^$' -fuzz FuzzReplay -fuzztime 30s ./pkg/proxy
python3 .github/scripts/repo_guard.py . --strict
```

### PostgreSQL 종단 간 테스트 (0.6.0)

`e2e/`는 별도 Go 모듈(프록시 본체는 의존성 없음)로, 실제 서버 앞에 Pyx를 띄우고 pgx와 (`PATH`에 있으면) psql로 검사합니다. 두 프로토콜의 허용·차단 문장, `MERGE`, 텍스트·바이너리 `COPY FROM STDIN`/`TO STDOUT` 왕복, `COPY ... PROGRAM` 차단, 다중 문장 쿼리와 파이프라인의 암묵적 트랜잭션(서버의 `SHOW lock_timeout`과 대조), 실행 중인 쿼리 뒤에 놓인 거부의 응답 순서, 80 MB 결과 행, 80 MB `CopyData`, 인증 전 크기 제한, 서버가 수직 탭을 어떻게 처리하는지, pgx 대용량 객체, libpq 방식의 대용량 객체 `FunctionCall`, `set_config`와 알 수 없는 OID에 대한 `FunctionCall` 거부를 다룹니다. CI는 PostgreSQL 16과 17에서 실행합니다. PostgreSQL 17은 `\v`를 공백으로 처리하지만(`DROP\vTABLE t` 실행), 16은 구문 오류로 거부합니다. Pyx는 공백으로 처리하므로 17과 일치하고, 16에서는 서버가 어차피 실행하지 않을 문장만 거부합니다.

```bash
docker run -d --name pyx-pg -e POSTGRES_USER=pyx -e POSTGRES_PASSWORD=pyx-e2e -e POSTGRES_DB=pyx -p 127.0.0.1:5432:5432 postgres:17
cd e2e
PYX_E2E_DSN="host=127.0.0.1 port=5432 user=pyx password=pyx-e2e dbname=pyx sslmode=disable" go test -v -race ./...
```

`PYX_E2E_DSN`이 없으면 테스트를 건너뜁니다.

## 라이선스

MIT License. Copyright (c) 2026 Jeong Hoon Kim (Aether Systems & Research Lab).
