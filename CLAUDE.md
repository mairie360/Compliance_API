# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`Compliance_API` (crate `compliance_api`, image `ghcr.io/mairie360/compliance-api`, dev port **3004**) is the
GDPR compliance service of a Mairie 360 instance (MAIR-498, epic MAIR-284). One runs in every mairie's
instance, next to the business APIs, and concentrates what touches erasure and the detection of personal data,
so that the business services do not carry it:

- **Rights**: the only service holding the Resend admin rights and the erasure rights on S3 and
  Redis. No API and no BFF carries them.
- **Continuous deterministic scan**: logs in the ingestion chain (masked before storage, a log store can hardly
  erase a line afterwards); the database in regular passes guided by the personal data inventory
  (Devops/Database `gdpr/inventory.yaml`: rows past their retention, erased or long-archived accounts that keep
  usable data; the free text of messages is out of scope); S3, Resend; Redis keys with a long TTL only
  (the others expire by themselves).
- **Erasure**: any personal data that should no longer exist (leak in a log, data of an erased user, retention
  exceeded) is erased. When a user is erased the service propagates it: Resend contact, S3
  objects, Redis keys and the user's backup encryption key (MAIR-500). Every step is replayable and retried.
- **Compliance journal**, without the data itself: which kind of data, where (service, storage, logger,
  column), when, and the log line with the value masked. It is also the mairie's proof of erasure (GDPR art. 28
  and 30).
- **Deterministic only**: no data leaves the instance.

Not now (future notes, do not implement): a local AI agent with a Mistral model hosted in the instance to
interpret the findings, and an anonymous export of the journal (line templates, kinds, places, dates) to a journal
shared by every mairie.

Generated from `API_template` (keep the shared skeleton in sync with it and the sibling APIs, see
`../CLAUDE.md`). The first PR only adapted the template (name, port 3004, compose stacks, CI, Renovate);
the scan, erasure and journal come next. The service ships no business endpoint yet (`v1` is an empty scope).

## Commands

Same aliases as the siblings (`.cargo/config.toml`): `cargo lint_check`, `cargo lint_fix`,
`cargo check_code` (clippy `-D warnings`), `cargo test` (Docker + GHCR pull access, testcontainers
via `mairie360_api_lib::test_setup::queries_setup::get_shared_db`), `cargo cov_test` (60 % line
gate, only `main.rs` and `lib.rs` excluded: handlers and validation count, test them), `cargo open_api`
(OpenAPI JSON on stdout).

Integration tests run the API's code as its own Postgres role, like in staging (MAIR-556):
`get_shared_db()` is the **superuser** URL, for fixtures only (seeding, creating a probe table and granting
it, see `tests/transaction_test.rs`); every `AppState` / query view under test connects with
`get_shared_db_as("compliance_api")` (`API_ROLE` in each test file). A query outside the grants of
Devops/Database's `api_grants.sql` then fails the test with `permission denied` (SQLSTATE `42501`): add the
grant there, never connect the code under test as the superuser. `tests/queries/db_role.rs` guards it. The
compose stacks connect the API as `compliance_api` too (`-Dcompliance_api_password` passed to Liquibase);
postgres, liquibase and the seeder keep the superuser. `TEST_DB_VERSION` in `.cargo/config.toml` (`dev`) and the
compose images (`${UPSTREAM_TAG:-dev}`, MAIR-998) follow the Database of the stage, which has the `compliance_api` role.

Access denials are tested, not assumed (MAIR-419): `tests/auth_gate_test.rs` (kept from the template) checks the
lib's JWT gate on a probe route of its own (no token, forged, expired, malformed, unknown or archived account,
percent-encoded path); this API's own routes are guarded by the service secret instead (`tests/mair_1309_internal_token.rs`). The lib answers
`401` for a bad token and `404` for a well-signed token naming an unknown or archived account. Every new endpoint
adds its own negative tests next to the positive ones: non-admin on an admin route, another user reading /
modifying / deleting the resource, an id in the body that differs from the id in the URL.

`access-matrix.yaml` (MAIR-1241, same model as the modules of Mairie360_API) says who may call each operation:
`public` (the probes) or `service` (the service secret). No agent role opens anything here.
`tests/endpoints/access_matrix.rs` fails when an operation of the OpenAPI is missing from it (or the reverse), then
calls each one without a credential, with the session of every role and with the secret. A new endpoint needs its
entry there.

End-to-end harnesses (what CI runs on `main` after the dev release; each spins up its own stack from a
standalone compose file, so env/image changes must be mirrored in all of them): `./integration_test.sh`
(`docker-compose-integration.yml`, newman replaying `tests/postman/collection.json` with
`tests/postman/environment.json`), `./security_test.sh` (ZAP), `./performance_test.sh` (k6). The
collection is a Postman v2.1 export. The compose file passes with `--env-var` the service secret of the run
(`internal_token` = `COMPLIANCE_API_TOKEN`, generated by `test_secrets.sh`) and `jwt_role_service`, a valid
session JWT with the role `service` that `integration_test.sh` signs with the run's key (the Postman sandbox
cannot sign EdDSA); the pre-request scripts derive a wrong secret of the same length and a truncated one. The
`Auth` folder checks the service-secret gate on `GET /api/v1/masking-patterns` (no database): missing, wrong
or truncated secret, the role-`service` JWT in `Authorization` or in the header, all `401`, plain text, nothing
echoed. The `Scan and erasure` folder replays the journeys: the role-`service` JWT cannot erase account 2 and
leaves no erasure behind, then the service runs a scan, erases account 2 and reads its steps back. `baseUrl` is
overridden with `--env-var` by the compose file; the committed default targets `localhost:3004`.

In those three stacks the API service is `image: ${IMAGE_REF}` (no `build:` block): CI sets `IMAGE_REF` to the
published `ghcr.io/mairie360/<name>:dev-<sha>` image, and the scripts build `compliance-api:local` from
`development.Dockerfile` when it is empty. That image is distroless (no shell, no curl), so readiness is a
`compliance-ready` sidecar polling `/ready` that dependent services wait on (`service_completed_successfully`). Every
stack sets `API_DOCS_ENABLED=true` (shared `x-common-env` anchor): without it the API serves neither Swagger UI nor
`/api-docs/openapi.json`, which newman, ZAP and k6 read.

The ZAP scan is authenticated and blocking: `security-scan` waits for the `seeder`, sets the `X-Internal-Token`
header of every request to the run's service secret (`COMPLIANCE_API_TOKEN` from `test_secrets.sh`, see the
comment in `docker-compose-security.yml`)
and fails on any alert not set to `IGNORE` / `OUTOFSCOPE` in `.zap/rules.tsv` (no `-I`; the file is the same in
every API). `-O http://<service>:<port>` is required, the spec's `servers` being unreachable from the ZAP
container. ZAP fuzzes every field from the spec examples, so an example that does not deserialize or a `500`
(value too long for its column, NUL byte, unmapped constraint violation) fails the job: fix the example or validate
the input, don't silence the alert. Do not reject `<` / `>` in free text to please ZAP (MAIR-426): a value echoed
in a JSON body served with `nosniff` is not an XSS, escaping is the front's job. If ZAP reports such a reflection,
set that rule to `IGNORE` in `.zap/rules.tsv` with the reason, in every API.

Both the ZAP and k6 stacks carry the OpenAPI coverage gate (MAIR-194) from mairie360/CICD `tests/`, available
as `cicd-repo/` (checked out by CI, cloned by the scripts at the pinned `cicd_version` otherwise, override with
`CICD_VERSION`; gitignored). ZAP runs with `--hook zap_hooks.py` and fails when an operation of the served spec was
never reached, or when an operation requiring authentication only got 401/403. The auth rule relies on the spec,
not on a scheme name (the hook only checks that `security` is non-empty):
`endpoints/swagger.rs::SecurityAddon` declares the `internal_token` scheme (API key in the `X-Internal-Token`
header; the other APIs use a `jwt` bearer scheme) at the top level and marks every operation outside `/api/`
public (`security: []`), mirroring `main.rs`.

**JWT configuration.** No route of this API accepts a JWT (see "Service authentication" below), but
`mairie360_api_lib`'s `AppState::new` still runs `enforce_jwt_config` at startup, so `JWT_PUBLIC_KEY` (and
`JWT_TIMEOUT`) stay required in every stack and deployment. Since lib 6.0.0 `JWT_SECRET` is no longer read.

Every `*_test.sh` sources `test_secrets.sh` (MAIR-428, MAIR-680): a fresh `COMPLIANCE_API_TOKEN`
(`openssl rand -hex 32`, an exported one of at least 32 characters wins), a fresh Ed25519 key pair (an exported
`JWT_PRIVATE_KEY` + `JWT_PUBLIC_KEY` pair wins) whose public key goes to the API, and
`sign_jwt <sub> <role> <ttl> [key]` to sign session tokens like Core for the negative cases. ZAP and k6 send the
secret in `X-Internal-Token`. The compose files require them (`${VAR:?}`). **No key, secret or token valid
anywhere is committed.** The dev stack defaults `COMPLIANCE_API_TOKEN` to an obvious placeholder and
`JWT_PUBLIC_KEY` to the lib's test public key with `JWT_ALLOW_WEAK_SECRET=true` (dev only): send that placeholder
(see `docker-compose.yml`) in the `X-Internal-Token` header of the calls to `localhost:3004`.

`load-test.js` is built on `coverage.js`: one handler per operation (`"METHOD /path"`), k6 aborts at init
otherwise; the spec it reads is the one served by the image under test, saved into the `openapi-spec` volume by
`compliance-ready`. Same shape as the five APIs (MAIR-195): the spec is split by HTTP method into a `reads` scenario
(GET, ramp up to 20 VUs, against fixtures created in `setup()` and removed in `teardown()`) and a `writes` scenario
(every other method, 2 VUs, each handler creating what it needs through `fixture()` and deleting it afterwards, so
handlers are order-independent), one `p(95)` threshold per `op` tag (200 ms reads, 500 ms writes) and
`http_req_failed < 1%`. k6 waits for the `seeder`, which runs with `ON_ERROR_STOP`. **Adding an endpoint = adding
its handler in `load-test.js`** (`readHandlers` or `writeHandlers`), nothing to do for ZAP. Seed in `init-test.sql`
the rows the spec's path examples point at (ZAP builds its requests from them) and only what the API cannot create.

Every leaf handler is mounted as `#[get("/")]` (etc.) inside its segment scope, so its URL ends with `/`: its
`#[utoipa::path]` must say `path = "/"` when the parent `doc.rs` nests it without a trailing slash, otherwise the
spec documents a URL actix answers `404` to. `tests/routing_test.rs` checks every published operation against the
mounted routes and catches it.

## Layout

- `src/main.rs` builds `AppState` from `REDIS_URL` + `DB_*` (the Postgres URL goes through
  `database::pg_url::build_pg_url`, which percent-encodes user, password and database name), serves Swagger UI at
  `/swagger-ui/` and the spec at `/api-docs/openapi.json` (the ZAP scan target) only when `API_DOCS_ENABLED=true`
  (never in production: consumers use the published package), mounts the public probes and
  `endpoints::config` under `/api`, whose handlers all take a `ServiceCaller` (`X-Internal-Token`, see
  "Service authentication" below; the lib's `JwtMiddleware` is not mounted).
- `src/endpoints/health.rs`: `GET /health` is the liveness probe (always `200 OK`, no dependency checked, so a
  Postgres outage does not restart every pod); `GET /ready` is the readiness probe (`SELECT 1` through
  `database::ping` and a Redis read, 2 s timeout each, `503 not ready: <deps>` otherwise). Point Kubernetes'
  `livenessProbe` at the first and `readinessProbe` at the second. At startup `main.rs` waits for Postgres
  (`health::wait_for_postgres`, 10 tries about 30 s in all) and exits with an error when it never answers: the lib
  would otherwise start without a pool and answer `500` to everything (MAIR-423). Redis stays optional at startup
  (the cache degrades to Postgres), `/ready` still reports it.
- `src/endpoints/` mirrors the URL path: each node has `mod.rs` (`config()`), and leaves have
  `endpoint.rs` (handler + `trigger_*` + error enum implementing `ResponseError` and
  `From<ApiLibError>`), `view.rs` (DTOs, private fields + getters) and `doc.rs` (utoipa), nested
  up to `endpoints/swagger.rs::ApiDoc` (prefix `/api/v1`).
- `src/endpoints/validation.rs`: request views with text fields implement `Validate` (length matching the
  Postgres column, no control character; `<`, `>` and `&` are legitimate text) and handlers extract them with
  `ValidatedJson` / `ValidatedQuery` instead of `web::Json` / `web::Query`, which answer `400` naming the field.
  Map the lib's `DbError::ForeignKeyViolation` / `UniqueViolation` to `4xx`, never `500`: call
  `endpoints::db_error::classify_db_error("<resource>/<op>", &e)` and map each `DbFailure` (`NotFound`, `Conflict`,
  `InvalidReference`, `Internal`) to a variant of the handler's error enum. Never `.map_err(|_| ...)`: the
  helper logs the cause, `Internal` at `error` (MAIR-421).
- Logs go through `tracing` (installed first thing in `main.rs` by the lib's `init_telemetry`, see "Logs and
  observability" below), which also carries actix's request log. No `println!` / `eprintln!` in new code.
  Responses carry `X-Content-Type-Options: nosniff` (`DefaultHeaders` in `main.rs`).
- Ids: path and body ids are `u64` in the API and `INT4` in Postgres. Convert with the lib's `id_to_sql` /
  `id_from_sql` (or `i32::try_from` answering `400`), never `as i32`: `2^32 + 1` would wrap to `1` and alias
  another row (MAIR-422). `lib.rs` and `main.rs` deny `clippy::cast_possible_truncation`, `cast_possible_wrap`
  and `cast_sign_loss`, so `cargo check_code` refuses the cast; do not silence them.
- Lists are bounded (MAIR-425): a list route takes `endpoints::pagination::PageParams` (`limit` 1-500, default
  100, `offset`) and runs `LIMIT` / `OFFSET` from `page()`, answering the page plus `total`; a feed that grows
  forever (messages, history) pages by cursor instead; a time-range query caps the width of the range. Rate
  limiting is not done per API: every call comes from a BFF, so a per-IP limit here would throttle all users at
  once. It belongs to the ingress / BFF layer.
- `src/database/<resource>/<op>/view.rs`: query views implementing `ApiRequestDto`, run through
  `state.get_smart_db()`. `fetch_one`/`fetch_all` SQL must return one JSON column
  (`SELECT to_jsonb(t) FROM (...) t`).
- A write spanning several queries, and an access check followed by the action it guards, runs in one
  transaction (MAIR-420): `let mut tx = state.get_smart_db().begin().await?;`, the queries on `tx`, then
  `tx.commit().await?`. An early `?` drops `tx` and rolls back what already ran; never compensate by hand with a
  `DELETE` whose error is ignored. A single CTE statement is fine too. `tests/transaction_test.rs` is the example.

## Logs and observability (MAIR-503)

Logs and traces come from `mairie360_api_lib::logging::telemetry` (feature `otel`), shared by every API: `main.rs`
only calls `init_telemetry("compliance-api")` and keeps the guard. There is no local telemetry module; read the lib
for the details.

- Logs on stdout in the format of every API: coloured text (`RUST_LOG`, default `info`), one JSON object per line
  with `LOG_FORMAT=json`. The request root span is hidden from them (it holds the client address and query string).
- Traces over OTLP/HTTP, opt-in: nothing is exported unless `OTEL_EXPORTER_OTLP_ENDPOINT` (or
  `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set, `OTEL_SDK_DISABLED=true` forces it off, a failing exporter is
  logged and never stops the API. `OTEL_SERVICE_NAME` defaults to `compliance-api`.
- `main.rs` wraps the app in the lib's `TracingLogger`, inside the request log (`middleware::Logger`, kept), so
  refused requests get a span too. Root spans are named `<METHOD> <route pattern>` and continue an incoming
  `traceparent`. The lib's `Redact` drops `http.client_ip` and the query string before export (MAIR-290, MAIR-501):
  build test providers with `telemetry::tracer_provider`, never `SdkTracerProvider::builder()`.
- Never add `opentelemetry*` / `tracing-actix-web` to `Cargo.toml`: use the lib's re-exports, its versions are
  coupled. `tracing-subscriber` is a dev-dependency only, for the test subscriber.
- `tests/telemetry_test.rs` asserts the request spans (status, route, continued trace id, no query string nor
  client address); the redaction of logs and spans is tested in the lib.

## CI and Renovate

`.github/workflows/cicd.yml` calls `mairie360/CICD` `APIs_cicd.yml` on pull requests (lint, build, tests) and
on pushes to `main` (plus releases and the three stacks). Its `integration_tests`,
`integration_and_security` and `performance_isolated` jobs run the three `*_test.sh` scripts with
`IMAGE_REF` set to the `dev-<sha>` image published by `release-dev`; no Postman variable or secret is needed. `renovate.json` is the
standard API config: org preset, GitHub Actions pinned by digest, the `cicd_version` custom manager and the
`mairie360/CICD` group (both references in `cicd.yml` bumped in one PR).

`auto-approve.yml` calls the reusable auto-approval of mairie360/CICD (same tag on `uses:` and `cicd_version`), which approves a Renovate PR only while Renovate alone wrote and pushed it and takes the approval back after any other push; `pull-requests: write` only (`tests/mair_685_auto_approve.rs`). Both `Dockerfile`s pin their base
images by digest (`tests/dockerfile_test.rs` enforces it) and build with `--locked`; the production one builds
the dependencies in their own cached layer first (MAIR-427). Every advisory ignored in `.cargo/audit.toml` carries
a comment saying why it does not apply and when to drop it: no bare ignore, and a patched version is taken with
`cargo update -p <crate>` rather than ignored.

## Pull request reviewers

Every PR requests a review from the whole team, minus its author: `CarolinHugo`, `LAURETbenjamin`, `MathTek` and `Quentintnrl` (`gh pr create … --reviewer CarolinHugo,LAURETbenjamin,MathTek`). `.github/CODEOWNERS` makes GitHub request them automatically as well.

## Service authentication and the database scan (MAIR-498)

- Only other services of the instance call this API: every handler under `/api` takes a
  `ServiceCaller` (`src/auth.rs`), which only accepts the instance's service secret in the
  `X-Internal-Token` header, compared in constant time (`subtle`), the same model as Auth_API's
  internal routes. The secret comes from `COMPLIANCE_API_TOKEN` (at least 32 characters); `main.rs`
  refuses to start without it, and an app built without the `ServiceToken` data refuses every
  call. **No JWT is accepted**, whatever its role: a session token is issued to agents, and an
  administrator could create a role named `service`. The `Authorization` header is
  ignored. The caller identity is always `internal` (the secret does not tell the services apart;
  no free-form caller name, it would reach the logs). `401` answers are plain text
  (`Missing or invalid service token.`) and never echo the value. `src/auth.rs` unit tests and
  `tests/mair_1309_internal_token.rs` check the gate; every caller (Deploiment, the business API,
  the collector, the scan CronJob) must be given the same secret.
- `src/store/`: `ComplianceStore` (trait, faked in tests) and `PgStore` (as the `compliance_api`
  role of Devops/Database: no read on personal tables, only `fn_compliance_scan()`, the journal and
  the erasure steps).
- `src/scan/`: `run_database_scan` journals each finding (counts and locations, never a value) in
  `compliance_journal`; `POST /api/v1/scans` runs it now, `main.rs` every `SCAN_INTERVAL_SECONDS`
  (6 h by default, `0` disables it). Needs a Database image with `mair-498-01` (Database #173,
  on Database main since `dev-76437e3`; the tests and the compose stacks run the Database of the stage, MAIR-998).

## Centralized erasure (MAIR-498)

`POST /api/v1/erasures/{userId}` (service secret) starts or resumes the erasure of a user, `GET`
reads its steps (`erasure_steps`). `src/erasure/mod.rs` runs the steps in order, each idempotent,
recorded and journaled as proof without the data (`compliance_journal`): Resend first
(it needs the e-mail of `fn_erasure_targets`), then the database
(`anonymize_user`, only once it is done since it clears the e-mail), then S3, Redis and the
backup key (by user id). A failed step stays `failed` with a value-free reason and is retried by
the background loop (`ERASURE_RETRY_SECONDS`, 300 by default); a service not configured on the
instance is recorded `done` with "not configured on this instance" (`erasure_skipped`).
Connectors (`src/erasure/connectors/`, env vars, all optional):
- Resend: `RESEND_API_KEY`, `RESEND_AUDIENCE_ID`, `RESEND_API_URL`; removes the audience contact.
- S3: `S3_ENDPOINT`, `S3_REGION`, `S3_ERASURE_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`,
  `S3_ERASURE_PREFIX` (`users/{user_id}/`).
- Redis: `REDIS_ERASURE_URL`, `REDIS_ERASURE_PATTERNS` (comma-separated, `{user_id}` replaced).
- Backup key (MAIR-500): `SCW_SECRET_KEY`, `SCW_DEFAULT_PROJECT_ID`, `SCW_REGION`, `KEY_MANAGER_URL`
  (tests); destroys the user's key in Scaleway Key Manager (`backup::keys`), see below.
Before any step, `fn_erasure_refusal` tells whether `anonymize_user()` would refuse (seeded
administrator, no other active administrator to take the account's objects over): the request then
answers `409 {"reason"}` (`404` for an unknown account), the unfinished steps are recorded `refused`
(terminal, never retried, journaled `erasure_refused`) and no step outside the database runs, so the
Resend contact of an account that stays is never deleted; a new request runs the steps again once it
is allowed. The `202` answer carries the steps and `anonymization`, the answer of `anonymize_user()`
when the database step ran in that request (the business API publishes its `revoked_sessions`).
After each scheduled scan, the accounts archived longer than the `users` retention policy
(`fn_archived_overdue_users`) are erased one by one through the same steps (`erase_archived_overdue`).
Tests fake the store and the connectors; Resend is tested against `wiremock`. Core is the only account system: there is no Keycloak step any more (`erasure_steps` rows of that step left by earlier versions are ignored until the Database release that removes them; `Storage::Keycloak` is only read back from old journal entries).

## Log masking patterns and Redis key scan (MAIR-498)

`masking-patterns.yaml` (embedded by `src/masking.rs`) lists the personal data a log line must
never carry (e-mail, French phone number, JWT, bearer token, argon2 hash), as RE2-compatible
regexes with their replacement. `GET /api/v1/masking-patterns` (service secret) serves them; the
instance's OpenTelemetry Collector (Deploiment) applies them before storage. IP addresses are kept
on purpose (security logs). Every pattern has a test in `src/masking.rs`; keep them RE2-only (no
look-around, no back-reference), the collector runs Go regexes.
`src/scan/redis_keys.rs` scans the keys of `REDIS_SCAN_URL` (optional) with `SCAN`, groups them by
prefix (before the first `:`) and journals `redis_no_ttl` / `redis_long_ttl` (TTL above
`REDIS_LONG_TTL_SECONDS`, 30 days by default): counts per prefix, never a key or a value. It runs
with the database scan (`run_scans`), from `POST /api/v1/scans` and the background loop.

## Scan of the stored logs (MAIR-1364)

The collector masks the logs with the precise patterns above before Cockpit stores them; the scan
reads them back to find what slipped through (`src/scan/logs.rs`). It only **lists**: nothing is
erased, no line is modified (the log store is only queried with `GET`), the human who reads the
list decides.
- **Source**: the Loki API of the Cockpit logs data source, optional like the other connectors:
  `COCKPIT_LOGS_URL` (base URL) and `COCKPIT_LOGS_TOKEN` (a Cockpit token that can read logs, sent as
  `X-Token`); without both the scan is skipped. `COCKPIT_LOGS_SELECTOR` (LogQL, every stream by
  default), `COCKPIT_LOGS_LOOKBACK_SECONDS` (first window, 24 h), `COCKPIT_LOGS_MAX_LINES` (per scan,
  20 000: a full read stops at its last line and the next scan goes on from there).
- **Patterns**: `broad-log-patterns.yaml`, deliberately wide (e-mail, phone, IBAN, social security
  number, JWT, bearer token, password hash, `password=`-like assignments, person fields), false
  positives expected. Separate from `masking-patterns.yaml`, which is synchronised with the
  collector in Deploiment: do not merge them. A pattern must not match the placeholders of the
  masking (`<email>`...): a correctly masked line is not a finding.
- **Journal**: one entry per match, `storage = logs`, `action = detected`, `kind = log_<pattern>`,
  `location` = `namespace/pod/container`, `masked_excerpt` = the line with the precise patterns and
  every broad match replaced, cut to 300 characters, `cause_hint` = `log_time=<RFC 3339>;pattern=<name>`.
  Never the value. One `log_scan_window` entry per scan holds the end of the window read
  (`until_ns=`), written in the same transaction, so a line is listed once and a failed write leaves
  nothing. A scan that did not run catches up on 7 days at most.
- **List**: `GET /api/v1/log-findings` (`limit`, `offset`; service secret), newest first. The
  database role needs `SELECT` on `compliance_journal` (it has it).
- Tests: `scan::logs` (patterns, masked line without the value, window, paging, `wiremock` Loki:
  `GET` only, errors without a line). Newman checks the route and its 401; the stacks configure no
  log store, so the injection itself is a unit test.

## Backups encrypted with a key per user (MAIR-500)

Crypto-shredding of the backups: the live database stays in clear; `src/backup/` and the second
binary `compliance-backup` (`/app/compliance-backup` in the image) seal a **throwaway copy** of it
before the backup Job of Devops/Deploiment hands it to restic.
- `plan.rs`: what is sealed, from the inventory (`gdpr/inventory.yaml` of Devops/Database): a table
  whose user column is erased by deletion moves the user's rows whole into the blob (unless another
  table references it: a restore would fail on the foreign key, only its columns are sealed then);
  otherwise the personal columns the erasure clears (`anonymize` / `delete`, identifiers kept),
  plus `users_audit_log.previous_data` / `new_data` (`ALSO_SEALED`: MAIR-289 hashes them at
  erasure). The user of a row is its `user_id`, else its first identifier column.
- `seal.rs`: per user, in one transaction with triggers off (`session_replication_role = replica`,
  superuser on the copy only), reads those values, encrypts them (AES-256-GCM, `crypto.rs`, aad =
  the user id) with a fresh data key of the user wrapped by the user's key in the key manager
  (`keys.rs`, envelope encryption: only the wrapped data key is in the backup), writes
  `users/<id>.json`, and replaces them in the copy by placeholders (`NULL`, `'sealed'`,
  `sealed-<id>@sealed.invalid` for an e-mail, `{}` for JSON). `unseal` puts back, in a restored
  database, every user whose key still answers; a destroyed key (erased user, 404) leaves the user
  sealed, i.e. restored anonymized. Nothing in a backup is ever modified.
- `keys.rs`: `KeyManager` trait; `ScalewayKeyManager` (REST `key-manager/v1alpha1`, one key
  `mairie360-user-<id>` per user, `generate-data-key` / `decrypt` / `DELETE`; exact field names to
  confirm on the first real run against Scaleway); `InMemoryKeyManager` for tests and local stacks.
- `tests/backup_test.rs` (testcontainers `postgres:18-alpine`): the sealed copy holds none of the
  marker values, no key is in the backup, a restore with every key gives the original back, and
  after destroying one user's key the untouched backup restores that user anonymized.


## Promotion to staging and prod (MAIR-494)

A push to `main` only releases dev (`cicd.yml` stops at `release-dev`). Staging and prod are manual:
`gh workflow run promote-staging.yml -R mairie360/Compliance_API [-f sha=<sha>]`, then `promote-prod.yml`
(environments `Staging` / `Prod`). Staging refuses a commit without `dev-<sha>` and a green main run, and runs
the integration, ZAP and k6 stacks on that image; prod refuses one without `staging-<sha>` and tags the version semantic-release computes
for that commit. `cicd.yml`, `promote-staging.yml` and `promote-prod.yml` pin the same mairie360/CICD release (one Renovate group).
