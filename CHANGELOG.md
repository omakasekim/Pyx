# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.1] - 2027-01-02

### Changed, please check before you upgrade
- Strict mode refuses statements that 0.8.0 let through. They do what a rule already forbids, but an application or migration that relied on them now gets an error. Run it in audit mode first, or check its files with `--inspect-file`; the forms are listed under Security.
- A locking statement pipelined behind a `SET lock_timeout` that the server has not answered yet waits for that answer, which costs one round trip to the server.

### Security
- Statements that passed although they do what a rule forbids, each confirmed on PostgreSQL 16:
  - `CREATE TABLE ... AS WITH d AS (DELETE FROM t RETURNING *) ...`, a parenthesized `(WITH d AS (DELETE ...) SELECT ...)`, and the statement or CTEs after a `SEARCH` or `CYCLE` clause;
  - `DELETE FROM ONLY (t)`, `UPDATE ONLY (t)`, `MERGE INTO ONLY (t)`, `TRUNCATE scratch, ONLY (users)` with only `scratch` allowlisted, and type changes in `ALTER TABLE t * ...` and `ALTER TABLE ONLY (t) ...`;
  - constant predicates with `NOT (...)`, parenthesized operands, `IS [NOT] TRUE/FALSE/NULL` or a quoted number (`NOT (1=0)`, `(1)=(1)`, `'1'=1`);
  - `VACUUM (FULL off, FULL)` and `VACUUM ("full")`; `ADD COLUMN ... DEFAULT "random"()`;
  - in `DO` blocks: the query of `FOR r IN DELETE ... RETURNING ... LOOP` and `FOR r IN EXECUTE '...' LOOP`, and `EXECUTE ('...')`.
- `lock_timeout` changes Pyx missed, after which locking DDL passed: `set_config` in a parenthesized query, `EXPLAIN ANALYZE`, `COPY (...) TO` or `CREATE TABLE ... AS`; `U&"..."` and `U&'...'` names; the end of `SET LOCAL` at `PREPARE TRANSACTION` and at a `COMMIT` in a `DO` block; a `ROLLBACK` in a `DO` block; and a `ROLLBACK` after a `COMMIT` in the same message (`BEGIN; ...; COMMIT; SET lock_timeout = '2s'; ROLLBACK`).
- `SET lock_timeout = 1_000_000` was read as 1 ms and passed `max_lock_timeout`. Hexadecimal, octal, binary and grouped numbers are now read as PostgreSQL 16 does.
- DDL that the server ran without a `lock_timeout` although Pyx had checked it. Fuzzing Pyx in front of PostgreSQL 16 with pipelined messages found these:
  - a `SET lock_timeout` or a locking statement sent before the answer to an earlier message arrived was judged as if that message would succeed. A statement that passes only because of an unanswered `SET` now waits for the answer;
  - Pyx took the text of a prepared statement from the last `Parse` or `Close` it forwarded, also when the server had rejected or skipped that message, and looked a portal's text up at `Execute` instead of at `Bind`. It now follows `ParseComplete` and `CloseComplete`;
  - `DISCARD ALL` in a pipeline is committed at once, so a later error no longer brings the old `lock_timeout` back in Pyx.

### Fixed
- `--inspect-file` called psql scripts clean without reading all of them. A byte-order mark or a `\set` line hid the first statement, and one quote in inline `COPY ... FROM STDIN` data (as `pg_dump` writes it) hid everything after it. Meta-commands and COPY data are now recognised, and line numbers stay those of the file.
- `--version` and the startup log said 0.7.0 in the 0.8.0 release.
- `--inspect ""`, for example from an unset shell variable, started the proxy and hung a CI job. An empty string is now inspected, and `--inspect-file ""` is an error.
- The statements in an SQL-standard function body (`BEGIN ATOMIC ... END`) were checked as if they ran, and its `END` counted as `COMMIT`, so DDL after it was refused for a missing `lock_timeout`.

## [0.8.0] - 2026-12-24

### Security
- `REINDEX (` crashed the whole proxy (index out of range), so any logged-in client could disconnect everyone. Fixed, and a panic on one connection now closes only that connection.
- Statements that ran on the server without Pyx seeing them: anything after a carriage return that ends a `--` comment, and after an `E'...'` string continued on the next line.
- `lock_timeout` changes Pyx missed, after which locking DDL passed: `DISCARD ALL`, `RESET "lock_timeout"`, values under 0.5 ms (PostgreSQL rounds them to 0), escapes such as `E'\x30'`, a quoted `"set_config"`, casts, a second `set_config` in one statement, and `set_config` in a CTE. A value Pyx cannot read, a parameter included, now counts as no timeout.
- A client that connected and sent nothing held a PostgreSQL connection for as long as it liked. Pyx now connects to the backend only after a valid startup packet and closes logins that take over 60 seconds (`Config.LoginTimeout`).

### Fixed
- After a `COPY ... FROM STDIN` over the extended protocol (as libpq's `PQexecParams` sends it), Pyx waited for a `ReadyForQuery` the server never sends. From then on each refusal arrived one message late, so a refused `DROP TABLE` looked like an empty success.
- One `EMFILE` on accept stopped the proxy, and it then hung until every client had left. It now retries.
- `TRUNCATE scratch *, users` passed when only `scratch` was allowlisted.
- Deeply nested parentheses in a `WHERE` took quadratic time.
- Lost audit records were silent. They are now logged and counted as `audit_write_errors` in `/metrics`, and the next record starts on its own line. Long SQL is no longer cut inside a character.
- `--report-json` could leave a half-written file; it is now replaced atomically.
- A refusal of a WARNING hazard was sent as an `ErrorResponse` with severity `WARNING`, which the protocol does not allow. Refusals are always `ERROR`.
- Pyx closed a forwarded `CancelRequest` before the server had acted on it.

### Added
- PL/pgSQL `DO` blocks are inspected statement by statement, `EXECUTE '...'` included.
- `TABLE_REWRITE_DDL` covers `ADD COLUMN` with a serial type, an identity or a stored generated column, and the `uuidv4()`/`uuidv7()` defaults of PostgreSQL 18.
- A `lock_timeout` from the startup packet (parameter or `options`) counts as configured.

### Changed
- Unknown keys and rule names in a policy file are errors instead of being ignored.
- `--help` exits with 0, and extra arguments are an error.
- README: removed the unmeasured latency claim and the list of untested drivers; added what Pyx cannot see.

## [0.7.0] - 2026-12-22

### Security
- The wire-protocol `FunctionCall` message (`'F'`) was forwarded unchecked, so a client could run any function by OID without SQL text for Pyx to inspect. A `FunctionCall` to `set_config('lock_timeout', '0', false)` disabled the server's lock timeout without Pyx seeing a `SET` (the e2e test failed on 0.6.1 against PostgreSQL 16 and 17). Pyx now forwards a `FunctionCall` only for the large-object functions libpq and drivers call this way (`lo_open`, `lo_close`, `loread`, `lowrite`, `lo_lseek`, `lo_lseek64`, `lo_creat`, `lo_create`, `lo_tell`, `lo_tell64`, `lo_truncate`, `lo_truncate64`, `lo_unlink` in `pg_catalog`) and for functions the policy allows. Any other target, an unknown OID and a malformed message get `ERROR` SQLSTATE `42501` in strict and audit mode alike, a `[pyx-blocked]` log line, a `BLOCK` audit event with `"protocol_msg": "FunctionCall"`, and the new `FUNCTION_CALL_DENIED` hazard count in `/metrics`. Before, an unknown OID reached the server and came back as its `42883`.

### Added
- OIDs are resolved by name per backend connection, not hardcoded: on a connection's first `FunctionCall` Pyx queries `pg_catalog.pg_proc` joined to `pg_namespace` for the allowlisted names, queued behind any work already sent and with its answer kept from the client, and then matches each call's OID to the schema and name the server reported (a `public.lo_open` stays refused). A failed lookup refuses the call and is retried on the next one. The built-in large-object OIDs are the same on PostgreSQL 16 and 17 (`lo_open` 952 ... `lo_truncate64` 3172), but libpq itself resolves them by name and policy-added functions have per-database OIDs.
- Policy key `allow_function_calls` and flag `--allow-function-call` (comma-separated, added to the policy list): extra `FunctionCall` targets as `schema.name`, or a bare `name` in any schema. Entries must be unquoted identifiers.
- `proxy.LargeObjectFunctions` and `gatekeeper.HazardFunctionCallDenied`.
- Tests: proxy tests for the allowlist in both modes, a policy-added function, a same-named function in another schema, a failed lookup, and a `FunctionCall` pipelined behind a query; e2e tests against PostgreSQL 16 and 17 for pgx's large-object API (1.1 MB write, read back, seek, tell, truncate, unlink), libpq-style large-object `FunctionCall`s inside a transaction, a refused `set_config(lock_timeout)` `FunctionCall` (the server keeps `2s`) and a refused unknown OID.

## [0.6.1] - 2026-12-22

### Fixed
- The vertical-tab e2e test failed on PostgreSQL 16 in CI: only PostgreSQL 17 and later treat `\v` as whitespace (checked on 17.12: `SELECT\v1` and `DROP\vTABLE t` run). PostgreSQL 16 rejects both as syntax errors, so the 0.4.0 note that "PostgreSQL's scanner treats `\v` as whitespace" holds from 17 on. The test now expects each version's behaviour. Pyx keeps treating `\v` as whitespace, which matches 17 and on 16 only refuses statements the server would not run. Pyx's behaviour is unchanged.

## [0.6.0] - 2026-12-22

### Added
- End-to-end suite against a real PostgreSQL server (`e2e/`, a separate Go module using pgx, so the proxy module keeps no dependencies). It starts Pyx in-process and covers allowed and refused statements on both protocols, `MERGE`, text and binary `COPY FROM STDIN`/`TO STDOUT` round trips, `COPY ... PROGRAM` refusals, implicit transactions in multi-statement queries and pipelines (each checked against the server's own `SHOW lock_timeout`), response order, an 80 MB result row, an 80 MB `CopyData` message, the pre-auth cap, psql (`\copy` in and out, a refusal) and vertical tab. Set `PYX_E2E_DSN` to run it; CI runs it against PostgreSQL 16 and 17 as a `services: postgres` job. Confirmed on PostgreSQL 17.12: the server treats `\v` as whitespace, so `SELECT\v1` and `DROP\vTABLE t` run, which is what the 0.4.0 lexer change assumed.
- `FuzzReplay` checks that replaying successful work reproduces the state Pyx assumed while forwarding it.
- `protocol.MsgCopyData`, `proxy.MaxClientCopyData`, and `SessionState.ApplyPipelineStatement`, `BeginPipelineStatement`, `EndPipeline`, `FailStatement` and `Equal`.

### Fixed
- Extended protocol: everything executed up to `Sync` outside `BEGIN` is one implicit transaction, but Pyx handled each `Execute` alone. A pipeline `SET lock_timeout = '2s'`, `ROLLBACK`, `Sync` (or a pgx batch with those two statements) left Pyx believing the timeout was set while PostgreSQL had rolled it back, so the next `ALTER TABLE` passed with no lock timeout. `ROLLBACK`/`ABORT` in a pipeline now undo the `SET`s before them, `COMMIT` keeps them, `SET LOCAL` lasts until `Sync`, and `BEGIN` takes the earlier statements into its block. Against PostgreSQL 17 the new e2e suite failed 9 checks on 0.5.0, 7 of them cases where Pyx's view of `lock_timeout` disagreed with the server's; all pass now.
- After a server error, Pyx restored the whole session to its state before the message. That was wrong when the message committed before failing: `SET lock_timeout = '2s'`, then `RESET lock_timeout; COMMIT; SELECT 1/0` (simple query or pipeline) brought the 2s back in Pyx although the `RESET` was committed. It also discarded messages the client had pipelined after the failed one, so `SELECT 1/0` and `RESET lock_timeout` sent back to back left Pyx with the old timeout. Pyx now counts completed statements, replays the failed message up to the failing statement with PostgreSQL's rollback rules, and re-applies the later queued messages.
- A portal bound while `lock_timeout` was set could be executed after another statement in the same pipeline set it to 0, and Pyx did not check it again. `Execute` now re-checks the statement when the session changed since its `Bind`.
- A refused query sent while an earlier query was still running was answered first, ahead of the earlier query's results. The refusal is now queued behind it (Pyx forwards a `Sync`, which the server answers with only `ReadyForQuery`, and sends the error just before it). A `FunctionCall` message now takes its place in that queue too; before, its `ReadyForQuery` was matched to the next query's bookkeeping.

### Changed
- After login, `CopyData` messages may be up to 1 GiB (PostgreSQL's own limit) instead of 64 MB, and those over 64 KiB are streamed to the server instead of buffered. One 60 MB `CopyData` allocated 122 MB in Pyx and now allocates 65 KiB; an 80 MB one used to close the connection and now goes through with 76 KiB. Other client messages keep the 64 MB cap.
- A single-statement simple query outside a transaction now ends its `SET LOCAL` when the message ends, rather than when `ReadyForQuery` arrives. The result is the same.

## [0.5.0] - 2026-12-22

### Added
- `MERGE` is inspected under the bulk-mutation rule. `MERGE ... WHEN MATCHED THEN DELETE/UPDATE` with a tautological `ON` (`ON true`, `ON 1=1`, `... OR 1=1`) and no tautology-free `WHEN ... AND` filter, and `WHEN NOT MATCHED BY SOURCE THEN DELETE/UPDATE` with an always-false `ON` (`ON false`, `ON 1 = 0`), were passed and are now `UNQUALIFIED_BULK_MUTATION`. This covers `WITH ... MERGE`, `MERGE ... RETURNING` inside a CTE (nested `WITH` included), `EXPLAIN ANALYZE` and `PREPARE ... AS`. `CASE ... WHEN ... THEN ... END` inside `ON`, `AND` filters and `UPDATE SET` is not mistaken for a clause. Allowlisted tables apply to the `MERGE` target.
- `COPY` policies. `COPY ... FROM/TO PROGRAM` is the new `COPY_PROGRAM` hazard (default `deny`: a `PANIC` hazard, blocked in strict mode at any `block_severity`). `COPY ... FROM/TO 'file'` (any string form, `E'...'` and `U&'...'` included) is the new `COPY_SERVER_FILE` hazard (default `warn`: a `WARNING` hazard). Configure with the policy keys `copy_program` / `copy_server_file` or the flags `--copy-program` / `--copy-server-file` (`deny`, `warn`, `allow`). `FROM STDIN` / `TO STDOUT` are not flagged, and the CopyIn/CopyOut sub-protocol keeps passing through, now covered by a proxy test.
- `--max-backend-message` (default `1GiB`) and `Config.MaxBackendMessage`; `protocol.ReadPacketLimit`, `ReadHeader`, `ReadBody`, `WriteHeader`, `MaxMessageSize`, `MaxPreAuthMessageSize`.
- `FuzzReadHeaderBody`; `FuzzInspect` has MERGE, COPY and implicit-block seeds and checks that bulk-mutation hazards always name a table and that non-COPY input never yields a COPY hazard (3.7M executions in 60 s, no failures).

### Fixed
- `COPY (DELETE FROM users RETURNING *) TO STDOUT` ran an unqualified delete that Pyx did not see. The query inside `COPY (...)` is now inspected like a CTE body.
- A multi-statement simple query outside `BEGIN` runs as one implicit transaction, but Pyx treated its `ROLLBACK` as a no-op, so `SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE ...` passed although PostgreSQL rolled the `SET` back and ran the DDL with no lock timeout. `ROLLBACK`/`ABORT` in such a message now undo the `SET`s before them, `COMMIT` ends `SET LOCAL`, the statements after start a new implicit block, and a `BEGIN` later in the message pulls the earlier statements into its block (so a later `ROLLBACK` undoes them). This holds across messages in the proxy too.
- Result rows over 64 MB dropped the connection: backend messages shared the 64 MB client cap. Backend messages now have their own cap (`--max-backend-message`, default 1 GiB), and bodies over 64 KiB that Pyx does not parse (`DataRow`, `CopyData`, ...) are streamed to the client instead of buffered. Relaying an 80 MB row allocates under 16 MB in the test (it previously closed the connection).

### Changed
- Before `AuthenticationOk`, client messages over 64 KiB are refused with SQLSTATE `08P01` instead of being read up to 64 MB and forwarded. PostgreSQL refuses authentication messages over 65535 bytes itself.
- `SET lock_timeout = 0; BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE ...` sent as one message now reports `TABLE_LOCK_DDL` instead of `LOCK_TIMEOUT_DISABLED`, because the `SET ... = 0` joins the block and is rolled back too. It is blocked either way.

## [0.4.0] - 2026-12-22

### Fixed
- `ROLLBACK` undoes every `SET` made inside the transaction, but Pyx kept the rolled-back `lock_timeout`, so `BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE ...` passed even though the DDL ran with no lock timeout. Pyx now restores the pre-transaction setting on `ROLLBACK`, `ABORT` and `ROLLBACK ... AND CHAIN`, tracks `SAVEPOINT`, `ROLLBACK TO [SAVEPOINT]` and `RELEASE [SAVEPOINT]`, and treats `COMMIT` of a block the backend has already aborted (ReadyForQuery `E`) as a rollback. `ROLLBACK WORK TO s`, `ROLLBACK TRANSACTION TO s`, `COMMIT PREPARED` and `ROLLBACK PREPARED` no longer end the tracked transaction.
- A vertical tab between keywords hid the statement: PostgreSQL's scanner treats `\v` as whitespace, so `DROP\vDATABASE prod` and `DELETE\vFROM users` ran on the server while Pyx saw an operator token. The lexer now treats `\v` as whitespace.
- A CTE body that starts with its own `WITH` list (`WITH a AS (WITH b AS (SELECT 1) DELETE FROM users RETURNING 1) SELECT 1`) was not inspected. Nested CTE bodies are now unwrapped.
- A client could make Pyx allocate 64 MB per connection, before authentication, by sending a 5-byte message header that announced a 64 MB body and then stalling. Message bodies now grow in 64 KiB steps as bytes arrive; a truncated 64 MB announcement costs at most 64 KiB.

### Changed
- `LexStatements` returns statements as capped subslices of one presized token slice instead of copying tokens into per-statement slices. `BenchmarkInspect` (five typical queries, Apple M4) went from 224 KiB and 712 allocations to 53 KiB and 409 allocations per run, and from about 110 µs to about 20 µs. Inspection results are unchanged on the 430-input fuzz corpus.

### Added
- `FuzzInspect` (no panics, inspection never mutates the caller's session, whitespace and comments between tokens never change the verdict), `FuzzReadPacket`, `FuzzStartupPacket` and `BenchmarkInspect`.

## [0.3.1] - 2026-12-20

### Fixed
- `EXPLAIN ANALYZE` and `PREPARE ... AS` hid the statement they run, so `EXPLAIN ANALYZE DELETE FROM users` passed the unqualified mutation check. The wrapped statement is now inspected like a bare one; plain `EXPLAIN` still passes.

## [0.3.0] - 2026-12-20

### Added
- Strict startup validation (`pkg/protocol/startup_audit.go`). Startup packets with duplicate keys, a missing or empty `user`, a `user` or `database` over 63 bytes (PostgreSQL would cut it), control characters, trailing bytes or a missing terminator are refused with SQLSTATE `08P01` before anything reaches the backend.
- Until the backend sends `AuthenticationOk`, only authentication replies and `Terminate` are forwarded. Anything else, `FunctionCall` included, is refused with SQLSTATE `28000`.

### Changed
- A client that sends queries ahead of `AuthenticationOk` to save a round trip is now refused.

## [0.2.0] - 2026-11-20

### Added
- SQL-aware zero-dependency PostgreSQL lexer (`pkg/gatekeeper/lexer.go`) handling `--` comments, nested `/* ... */` block comments, single-quoted and `E'...'` strings, double-quoted identifiers, dollar-quoted literals (`$tag$...$tag$`), and multi-statement splitting with 1-based line numbers.
- Connection/transaction `SessionState` (`pkg/gatekeeper/session.go`) tracking `BEGIN`/`COMMIT`/`ROLLBACK`, `SET [LOCAL|SESSION] lock_timeout`, `RESET`, and `set_config('lock_timeout', ...)` across queries and batches.
- Expanded SQL policy rules: `TABLE_REWRITE_DDL` (`ALTER COLUMN TYPE`, volatile `ADD COLUMN ... DEFAULT`), `DROP_DATABASE_OR_SCHEMA` (`DROP DATABASE`, `DROP SCHEMA ... CASCADE`), `LOCK_TIMEOUT_DISABLED` (preventing `lock_timeout = '0'` bypasses), `LOCK_TIMEOUT_EXCEEDED`, `VACUUM (FULL)` parenthesized options, `LOCK TABLE` (permitting `NOWAIT`), non-concurrent `REINDEX`, writable CTE mutation inspection, and tautological `WHERE` predicate detection (`TRUE`, `1=1`, `'a'='a'`, `... OR 1=1`) while permitting dynamic builder patterns (`WHERE 1=1 AND col = $1`).
- Configurable JSON `Policy` support (`--policy`, `--max-lock-timeout`) with rule disabling, table allowlists, and custom blocking severity thresholds.
- Stateful Extended Query Protocol handling (`Parse`, `Bind`, `Describe`, `Execute`, `Close`, `Sync`) with named prepared statement tracking, Bind-time session re-validation (TOCTOU prevention), wire-compliant error absorption until `Sync`, pipelined partial-batch error injection, and transaction status (`I`/`T`/`E`) preservation.
- Startup protocol handling for `GSSENCRequest`, `CancelRequest`, and v3.0 startup parameter extraction (`user`, `database`, `application_name`).
- Bounded-memory latency percentile tracker (`min`, `mean`, `p50`, `p95`, `p99`, `max` microseconds) for both gatekeeper inspection and backend execution, per-hazard-type counters, structured NDJSON audit logging (`--audit-log`), optional HTTP `/metrics` & `/healthz` server (`--metrics-addr`), and shutdown JSON report export (`--report-json`).
- Standalone SQL file/stdin inspection (`--inspect-file`) and JSON report output (`--format json`) in `cmd/pyx`.
- Comprehensive unit, protocol, CLI, and concurrent race-tested proxy integration test suites.

### Fixed
- `protocol.Packet.WriteTo` now conforms to `io.WriterTo` (`(int64, error)`), resolving `go vet` `stdmethods` errors and avoiding split writes on small frames via a stack buffer.
- Serialized client socket writes per connection and protected listener lifecycle fields under mutex to eliminate frame interleaving and startup/shutdown races.

## [0.1.0] - 2026-11-08

### Added
- Initial release of Pyx deterministic PostgreSQL wire-protocol proxy and query gatekeeper in Go.
- Wire-level framing for PostgreSQL 3.0 protocol parsing ('Q', 'P', 'B', 'E', 'Z', 'C', 'S').
- Zero-external-dependency gatekeeper inspecting table-locking DDL without lock timeouts, non-concurrent index operations, unqualified bulk mutations, and VACUUM FULL.
- Dual procedure execution: `--mode strict` (active wire-level rejection returning SQLSTATE 55P03/54000 ErrorResponse packets) vs `--mode audit` (passive logging and telemetry monitoring).
- Standalone CLI query inspector (`--inspect`).
- Deterministic mock TCP proxy test suite and zero-allocation message encoder.
