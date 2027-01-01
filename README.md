# Pyx: Deterministic PostgreSQL Wire-Protocol Proxy & Query Gatekeeper

Pyx is a zero-dependency TCP proxy implementing the PostgreSQL 3.0 frontend/backend protocol in pure Go. It sits transparently between application services and PostgreSQL instances, intercepting simple and extended query traffic at the wire level and enforcing database locking, migration, table-rewrite, and mutation policies before dangerous statements reach the database engine.

## Architectural Overview

```
Application / Service
        |  PostgreSQL 3.0 Wire Protocol ('Q', 'P', 'B', 'D', 'E', 'C', 'S')
        v
+-------------------------------------------------------------------+
| Pyx Wire Gatekeeper (:5433)                                       |
|                                                                   |
| 1. Bidirectional Wire Framing & Handshake                         |
|    - SSLRequest / GSSENCRequest / CancelRequest handling          |
|    - Extended Query state machine (Parse/Bind/Execute/Close/Sync) |
|    - Prepared-statement & connection SessionState tracking        |
|                                                                   |
| 2. SQL-Aware Lexer & Policy Gatekeeper                            |
|    - Strips comments (--, nested /* */), string & $tag$ literals  |
|    - Table-locking DDL without bounded lock_timeout               |
|    - Full table-rewrite DDL (ALTER COLUMN TYPE, volatile DEFAULT, |
|      serial, identity and stored generated columns)               |
|    - The same rules inside DO blocks                              |
|    - Non-concurrent index creation / drops & VACUUM (FULL)        |
|    - Unqualified & tautological bulk UPDATE / DELETE / MERGE      |
|    - Destructive DROP DATABASE / DROP SCHEMA CASCADE              |
|    - COPY ... PROGRAM and COPY to or from server files            |
|                                                                   |
| 3. Enforcement & Telemetry                                        |
|    - Mode Strict: Synthesize ErrorResponse ('E') & Sync recovery  |
|    - Mode Audit: Forward packet and emit NDJSON audit telemetry   |
|    - Live /metrics JSON endpoint & latency percentile tracking    |
+-------------------------------------------------------------------+
        |  Safe Queries Only (Strict)
        v
PostgreSQL Database Instance (:5432)
```

## Why Wire-Level Enforcement

Static migration linters in CI only catch committed migration scripts; they cannot protect against:
1. Ad-hoc production hotfixes executed by operators.
2. ORM migrations executed during application bootstrap.
3. Unqualified or tautological bulk mutations triggered by application bugs or prepared statements.
4. Prepared-statement TOCTOU reuse after a transaction-local `lock_timeout` expires.

By enforcing policy directly inside the network layer, Pyx rejects hazardous operations with native PostgreSQL `ErrorResponse` packets (SQLSTATE `55P03`, `54000`, `42501`) while preserving transaction status (`I`/`T`/`E`) and extended query synchronization so ordinary client libraries keep working. The end-to-end suite runs pgx and psql through Pyx; other drivers use the same protocol but are not tested here.

## Dual Operational Procedures

Pyx provides two operational modes to fit both CI staging pipelines and high-throughput production clusters:

### 1. Strict Enforcement Mode (`--mode strict`)
- Active query rejection across both Simple (`Q`) and Extended (`P`/`B`/`D`/`E`/`S`) query protocols.
- For simple queries, Pyx halts forwarding and returns a native `ErrorResponse ('E')` followed by `ReadyForQuery ('Z')` matching the backend's active transaction state.
- For extended queries, Pyx absorbs trailing `Bind`/`Describe`/`Execute` messages until `Sync ('S')` (and handles pipelined partial batches cleanly) so the connection stays wire-synchronized without dropping or desynchronizing the backend.

### 2. Audit & Telemetry Mode (`--mode audit`)
- Passive monitoring.
- Inspects incoming traffic on the fly, records per-hazard counters and latency histograms, emits structured NDJSON audit events when `--audit-log` is configured, and forwards packets transparently to PostgreSQL.

## Hazard Detection Matrix

| Hazard Identifier | Target Operations | Severity | SQLSTATE | Remediation |
| :--- | :--- | :--- | :---: | :--- |
| `TABLE_LOCK_DDL` | `ALTER TABLE`, `DROP TABLE`, `TRUNCATE`, `LOCK TABLE` (without `NOWAIT`), `CLUSTER`, non-concurrent `REINDEX` without active `lock_timeout` | `ERROR` | `55P03` | Prepend `SET LOCAL lock_timeout = '2s';` |
| `LOCK_TIMEOUT_DISABLED` | Table-locking DDL while `lock_timeout` is explicitly `0` or `DEFAULT` | `ERROR` | `55P03` | Configure a positive bounded `lock_timeout` |
| `LOCK_TIMEOUT_EXCEEDED` | `lock_timeout` exceeding policy `max_lock_timeout` ceiling | `ERROR` | `55P03` | Lower `lock_timeout` within configured policy limit |
| `TABLE_REWRITE_DDL` | `ALTER TABLE ... ALTER COLUMN TYPE`, `ADD COLUMN ... DEFAULT <volatile_fn()>`, and `ADD COLUMN` with a serial type, `GENERATED ... AS IDENTITY` or `GENERATED ... STORED` | `ERROR` | `55P03` | Use expand-and-contract or nullable column + batched backfill |
| `NON_CONCURRENT_INDEX` | `CREATE [UNIQUE] INDEX` without `CONCURRENTLY` | `ERROR` | `54000` | Use `CREATE [UNIQUE] INDEX CONCURRENTLY` |
| `NON_CONCURRENT_DROP_INDEX` | `DROP INDEX` without `CONCURRENTLY` | `WARNING` | `54000` | Use `DROP INDEX CONCURRENTLY` |
| `VACUUM_FULL` | `VACUUM FULL` and `VACUUM (FULL ...)` | `ERROR` | `55P03` | Use standard `VACUUM` or `pg_repack` |
| `UNQUALIFIED_BULK_MUTATION` | `UPDATE`/`DELETE` (including aliases, `ONLY`, writable CTEs, `COPY (...) TO`, `CREATE TABLE ... AS`, `EXPLAIN ANALYZE` and `PREPARE ... AS` wrappers) with missing or tautological `WHERE` (`TRUE`, `1=1`, `'a'='a'`, `NOT (1=0)`, `... OR 1=1`); `MERGE ... WHEN MATCHED THEN DELETE/UPDATE` with a tautological `ON` and no `AND` filter, or `WHEN NOT MATCHED BY SOURCE THEN DELETE/UPDATE` with an always-false `ON` (same wrappers and CTE positions) | `ERROR` | `54000` | Supply a selective row-filtering `WHERE` predicate, `ON` condition or `WHEN ... AND` filter |
| `DROP_DATABASE_OR_SCHEMA` | `DROP DATABASE`, `DROP SCHEMA ... CASCADE` | `PANIC` (wire `ERROR`) | `42501` | Execute via controlled administrative runbooks |
| `COPY_PROGRAM` | `COPY ... FROM PROGRAM` / `COPY ... TO PROGRAM` (runs a shell command on the database server) | `PANIC` by default (`copy_program`) | `42501` | Stream through the client: `COPY ... FROM STDIN` / `TO STDOUT` (psql `\copy`) |
| `COPY_SERVER_FILE` | `COPY ... FROM 'file'` / `COPY ... TO 'file'` (reads or writes the server's file system) | `WARNING` by default (`copy_server_file`) | `42501` | Stream through the client: `COPY ... FROM STDIN` / `TO STDOUT` (psql `\copy`) |
| `FUNCTION_CALL_DENIED` | Wire-protocol `FunctionCall` (`'F'`) message for a function outside the allowlist (see below) | `PANIC` (wire `ERROR`), refused in every mode | `42501` | Call the function from SQL, or add it to `allow_function_calls` |

`COPY ... FROM STDIN` and `COPY ... TO STDOUT` are not flagged, and their CopyIn/CopyOut sub-protocol (`CopyData`, `CopyDone`, `CopyFail`) passes through unchanged. The COPY policies take `deny` (a `PANIC` hazard, blocked in strict mode at every `block_severity`), `warn` (a `WARNING` hazard, blocked only when `block_severity` is `WARNING` or `NOTICE`) or `allow` (no hazard).

## Transaction-Aware `lock_timeout` Tracking

Pyx follows `lock_timeout` the way PostgreSQL scopes it: `SET LOCAL` lasts until the transaction ends, `ROLLBACK`/`ABORT` undo every `SET` made inside the transaction, `ROLLBACK TO SAVEPOINT` undoes the ones made after the savepoint, and `COMMIT` of an aborted transaction is a rollback. `set_config('lock_timeout', ...)` is tracked the same way.

A simple query with several statements and no `BEGIN` runs as one implicit transaction, and Pyx models it the same way: a `ROLLBACK` or `ABORT` inside it undoes the `SET`s before it (`SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE ...` is flagged), `COMMIT` ends a `SET LOCAL`, and a `BEGIN` later in the message pulls the earlier statements into its block, so a later `ROLLBACK` undoes them too. `--inspect` and `--inspect-file` read their input as one such message.

The extended protocol (`Parse`/`Bind`/`Execute`, as used by pgx, JDBC and libpq pipelines) gets the same treatment: outside `BEGIN`, everything executed up to the next `Sync` is one implicit transaction. A `ROLLBACK` there undoes the `SET`s executed before it, `COMMIT` keeps them, `SET LOCAL` lasts until the `Sync` (so `SET LOCAL lock_timeout = '2s'` covers a DDL `Execute` later in the same pipeline), and a `BEGIN` pulls the earlier statements into its block.

When the server reports an error, Pyx counts the statements it completed first and replays the message up to the failed one: an implicit transaction is rolled back from its start (or from its last `COMMIT`), and an explicit block stays aborted until `ROLLBACK`. Messages the client pipelined after the failed one are applied again on top. Every case above is checked against PostgreSQL 16 and 17 in the end-to-end suite.

A prepared statement is checked at `Parse`, again at `Bind`, and once more at `Execute` if a statement executed since the `Bind` changed the session (for example `SET lock_timeout = 0` run between binding and executing a DDL portal). A statement that passes only because of a `SET` the server has not answered yet waits for that answer, which costs a pipelining client one round trip. A refusal for a message queued behind work still running on the server is held back and sent in order, just before the server's `ReadyForQuery` for it.

A `lock_timeout` given at connection time, as a startup parameter (`lock_timeout=2s` in a pgx DSN) or in `options=-c lock_timeout=2s`, counts as configured, and `RESET`, `SET ... TO DEFAULT` and `DISCARD ALL` return to it. Pyx cannot see a default set with `ALTER ROLE`, `ALTER DATABASE` or in `postgresql.conf`, and still asks for a timeout there. PostgreSQL keeps `lock_timeout` in whole milliseconds, so `'100us'` is 0, no timeout, and is treated so. If Pyx cannot read the value (`set_config('lock_timeout', $1, false)`, an expression), it assumes no timeout.

## DO Blocks and Limits

The statements in a `DO` block written in PL/pgSQL are checked one by one with the same rules, as if every branch ran: `DO $$ BEGIN DROP TABLE t; END $$` needs a `lock_timeout` like a bare `DROP TABLE`, and a `SET LOCAL lock_timeout` earlier in the block counts. `COMMIT` and `ROLLBACK` in the block end a `SET LOCAL` as they do on the server. The query a `FOR` loop runs over is checked too, and so is `EXECUTE` of a string literal; when the text is built at run time (`||`, `format()`), only the DDL that is visible in the literal is.

Pyx guards against mistakes. It is not a security boundary against someone who writes SQL to get past it: it does not see what functions, procedures, triggers or rules do when they are called, nor SQL text built at run time, and it assumes `standard_conforming_strings = on` (PostgreSQL's default).

## FunctionCall Allowlist

The legacy `FunctionCall` message (`'F'`) runs a function by OID with no SQL text, so Pyx cannot inspect it: before 0.7.0 a `FunctionCall` to `set_config('lock_timeout', '0', false)` changed the server's `lock_timeout` without Pyx seeing a `SET`. Since 0.7.0 Pyx forwards a `FunctionCall` only when its target is one of the large-object functions libpq and drivers call this way (`pg_catalog.lo_open`, `lo_close`, `loread`, `lowrite`, `lo_lseek`, `lo_lseek64`, `lo_creat`, `lo_create`, `lo_tell`, `lo_tell64`, `lo_truncate`, `lo_truncate64`, `lo_unlink`) or a function named in the policy. Every other `FunctionCall`, a malformed one, and an unknown OID get `ERROR` SQLSTATE `42501` in strict and audit mode alike; the refusal goes to the log and to the audit trail (`"protocol_msg": "FunctionCall"`, decision `BLOCK`) and counts as `FUNCTION_CALL_DENIED` in `/metrics`. Large objects used from SQL (pgx's `LargeObjects`, `SELECT lo_open(...)`) are ordinary queries and are not affected.

Pyx learns the OIDs from the server itself. On a connection's first `FunctionCall` it queries `pg_catalog.pg_proc` joined to `pg_namespace` for the allowlisted names (once per connection, in order behind any work already queued, with the answer kept from the client) and then checks each call's OID against the schema and name the server reported. OIDs are not hardcoded: the built-in large-object OIDs are the same on PostgreSQL 16 and 17, but libpq itself looks them up by name, and functions added by policy have per-database OIDs. If the lookup fails (for example inside an already aborted transaction), the call is refused and the next `FunctionCall` tries again. A `FunctionCall` sent inside an unfinished extended-query batch (before `Sync`) is refused if the lookup has not run yet.

Allow more functions with the policy key `allow_function_calls` or `--allow-function-call` (comma-separated; added to the policy file's list). An entry is `schema.name` or a bare `name`, which matches a function of that name in any schema. Names must be unquoted identifiers. Pyx does not inspect what an allowed function does.

## Message Size Limits

- Before the backend sends `AuthenticationOk`, client messages over 64 KiB are refused with SQLSTATE `08P01` and the connection is closed. PostgreSQL itself refuses authentication messages over 65535 bytes.
- After login, client messages are capped at 64 MB, except `CopyData`, which may be up to 1 GiB (PostgreSQL's own limit). `CopyData` over 64 KiB is streamed to the server as it arrives: one 60 MB `CopyData` used to allocate 122 MB in Pyx and now allocates 65 KiB, and an 80 MB one, which used to close the connection, goes through with 76 KiB.
- Backend-to-client messages are capped by `--max-backend-message` (default `1GiB`, PostgreSQL's own limit on one value). Bodies over 64 KiB that Pyx does not need to parse, such as large `DataRow` and `CopyData` messages, are streamed to the client as they arrive instead of being buffered, so a large result row costs Pyx a copy buffer, not its size.

## Timeouts and Failures

- A client has 60 seconds to log in (PostgreSQL's default `authentication_timeout`). Pyx connects to the backend only after a valid startup packet, so connections that say nothing hold no PostgreSQL slot.
- Running out of file descriptors makes Pyx wait and retry instead of stopping. An internal error closes the connection it happened on, not the proxy.
- Each audit record is one appended write. If a write fails (a full disk), Pyx logs it once, counts the lost records in `audit_write_errors` in `/metrics`, and goes on relaying. `--report-json` replaces its file atomically.
- On SIGINT or SIGTERM Pyx closes all connections at once; it does not wait for running queries.

## Login Checks

Both modes refuse ambiguous logins, so the name Pyx logs is the name PostgreSQL uses:

- Startup packets with duplicate keys, no `user`, a `user` or `database` over 63 bytes, control characters in a name, or malformed framing get SQLSTATE `08P01`. Nothing is sent to the backend.
- Before the backend sends `AuthenticationOk`, only authentication replies and `Terminate` are forwarded. Other messages get SQLSTATE `28000`.

## Quickstart

### Installation
Compile with Go 1.23+:
```bash
go build -o bin/pyx ./cmd/pyx
```

### Run Wire Proxy
Start Pyx listening on port 5433, forwarding traffic to PostgreSQL on 5432:
```bash
# Strict enforcement with NDJSON audit log and live /metrics HTTP endpoint
./bin/pyx \
  --listen :5433 \
  --target localhost:5432 \
  --mode strict \
  --max-lock-timeout 5s \
  --audit-log /var/log/pyx-audit.ndjson \
  --metrics-addr 127.0.0.1:9090 \
  --report-json /var/log/pyx-summary.json \
  --max-backend-message 1GiB \
  --copy-program deny \
  --copy-server-file warn

# Audit telemetry mode
./bin/pyx --listen :5433 --target localhost:5432 --mode audit --audit-log -
```

### Standalone Query & Migration File Inspection
Inspect inline SQL strings, migration files, or stdin in CI pipelines and pre-commit hooks with human-readable text or structured JSON output:
```bash
# Inline query check
./bin/pyx --inspect "ALTER TABLE users ADD COLUMN phone VARCHAR(20);" --mode strict

# Inspect a SQL migration file as JSON with a lock_timeout cap
./bin/pyx --inspect-file db/migrations/0042.sql --max-lock-timeout 5s --format json

# psql scripts and pg_dump output work too: meta-commands and inline COPY data are skipped
./bin/pyx --inspect-file dump.sql

# Inspect from stdin using a policy file
cat migration.sql | ./bin/pyx --inspect-file - --policy policy.json --format json
```

### Policy Configuration (`--policy`)
`--copy-program` and `--copy-server-file` override the policy file, and `--allow-function-call` adds to its `allow_function_calls`. The table allowlist applies to `MERGE` targets but not to COPY policies. Unknown keys and unknown rule names are errors.

```json
{
  "strict_mode": true,
  "block_severity": "ERROR",
  "max_lock_timeout": "5s",
  "disabled_rules": ["NON_CONCURRENT_DROP_INDEX"],
  "allowlisted_tables": ["scratch_imports", "staging.temp_events"],
  "copy_program": "deny",
  "copy_server_file": "warn",
  "allow_function_calls": ["app.refresh_cache"]
}
```

### Live Telemetry Endpoints (`--metrics-addr`)
- `GET /metrics`: JSON snapshot including active/total connections, simple/extended query counts, allowed/blocked/audited counts, per-hazard-type breakdown, and microsecond latency percentiles (`min`, `mean`, `p50`, `p95`, `p99`, `max`) for both gatekeeper inspection and backend execution.
- `GET /healthz`: JSON liveness summary with active mode and connection counters.

## Verification

```bash
go vet ./...
go test -v -race -cover ./...
go test -run '^$' -bench . -benchmem ./pkg/gatekeeper
go test -run '^$' -fuzz FuzzInspect -fuzztime 60s ./pkg/gatekeeper
go test -run '^$' -fuzz FuzzReadPacket -fuzztime 30s ./pkg/protocol
go test -run '^$' -fuzz FuzzReadHeaderBody -fuzztime 30s ./pkg/protocol
go test -run '^$' -fuzz FuzzReplay -fuzztime 30s ./pkg/proxy
go build ./...
python3 .github/scripts/repo_guard.py . --strict
```

### End-to-end tests against PostgreSQL

`e2e/` is a separate Go module (so the proxy itself keeps no dependencies) that starts Pyx in front of a real server and drives it with pgx and, when it is on `PATH`, psql. It covers allowed and refused statements on both protocols, `MERGE`, `COPY FROM STDIN`/`TO STDOUT` round trips in text and binary, `COPY ... PROGRAM` refusals, implicit transactions in multi-statement queries and in pipelines (checked against the server's own `SHOW lock_timeout`), response order with refusals queued behind running queries, an 80 MB result row, an 80 MB `CopyData` message, the pre-auth size cap, how the server lexes a vertical tab, pgx large objects, libpq-style large-object `FunctionCall`s, and refused `FunctionCall`s to `set_config` and to an unknown OID. CI runs it against PostgreSQL 16 and 17. PostgreSQL 17 treats `\v` as whitespace (`DROP\vTABLE t` runs), while 16 rejects it as a syntax error; Pyx treats it as whitespace, which matches 17 and only refuses, on 16, statements the server would not run.

```bash
docker run -d --name pyx-pg -e POSTGRES_USER=pyx -e POSTGRES_PASSWORD=pyx-e2e -e POSTGRES_DB=pyx -p 127.0.0.1:5432:5432 postgres:17
cd e2e
PYX_E2E_DSN="host=127.0.0.1 port=5432 user=pyx password=pyx-e2e dbname=pyx sslmode=disable" go test -v -race ./...
```

Without `PYX_E2E_DSN` the suite skips itself.

## License

MIT License - Copyright (c) 2026 Jeong Hoon Kim
