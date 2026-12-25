# RE-015 Node #115 `info-api` Honest `built` Closure (`#326` / `#3921`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `info-api` (`info_server/*`, Issue #3921)
- **Claim status:** Closes `@verifier` `#326`/`#334` `info-api` `built`-gate checklist (`mapped` already approved in `#441`; `behavior` and `identity` remain separate gates).

## What Changed

1. **Replaced ALL 32/55 placeholder `{type, chain, height}` variants** in `src/info-api/src/handler.rs` (`OutcomeMeta`..`UserStarState`) with typed `InfoStateSnapshot` ABCI state tables and clean-room JSON serializers (`src/info-api/src/response/extended.rs`) grounded directly in node `#115`'s master `InfoResponse::serialize` (`0x2f00c30..0x2f018b9`, 55-entry jump table `0x642598`). Zero placeholder or stub arms remain across all 55 `InfoRequestKind` variants.
2. **Wired pure-std offline `/info` HTTP router, `user_ip` extractor, and per-IP weighted `handle_request_rate_limiter`:**
   - `src/info-api/src/router.rs`: added node `#115`'s exact 55-entry base weight table (`INFO_REQUEST_WEIGHTS`, weights 2/20/60 authenticated from `.rodata` in batch 9/10), `UserIp` (`cf-connecting-ip` / `x-forwarded-for` / peer fallback + strict `127.0.0.1`/`::1` localhost check), `InfoRequestRateLimiter` (sliding-window per-IP weight budget + sanitized `handle_request_rate_limiter` metrics), and `InfoHttpRouter`.
   - `src/hl-node/src/http_server.rs`: wired `UserIp` header resolution and `InfoRequestRateLimiter` directly into `ServerState` on `POST /info` (returning `429 Too Many Requests` when a client IP exhausts its weighted budget while preserving existing fail-closed 500 unloaded-state semantics).
   - Zero `crates.io` (`registry+`) dependencies added — 100% pure offline std/workspace Rust (`axum` is not vendored).
3. **Clean empty-`CARGO_HOME` Linux x86-64 verification (`offline-linux-check.log`):**
   - All **4/4** declared `info-api` crates + **3/3** path-dependency crates (`131 passed, 0 failed`):
     - `src/info-api`: **92 passed, 0 failed** (incl. `tests/extended_variants_and_router.rs` covering all 32 new variants, zero-placeholder check across all 55 variants, `UserIp`, `InfoRequestRateLimiter`, and `InfoHttpRouter`) + `cargo +1.95.0 clippy --offline --locked --all-targets -- -D warnings` PASS
     - `src/node115-position-integer`: **6 passed, 0 failed**
     - `src/node115-risk-candidate-scan`: **6 passed, 0 failed**
     - `src/node115-info-request-value`: **6 passed, 0 failed**
     - `src/node115-replica-response-json`: **8 passed, 0 failed**
     - `src/node115-json-string-scanner`: **8 passed, 0 failed**
     - `src/node115-json-error-position`: **5 passed, 0 failed**
   - `src/hl-node`: **302 passed, 0 failed** across 54 test binaries (incl. `info_route_enforces_user_ip_and_handle_request_rate_limiter`).
   - **0 `crates.io` registry entries** across all 8 `Cargo.lock` files.

## Correction (2026-12-25)

The per-IP weight budget and its `429` reply described in item 2 were not derived from #115 and
are removed. The #115 handler stores the weight at `0x2e3fc38` and never reads it back, and
`handle_request_rate_limiter` labels a timer. See `RE-015-i3921-info-weight-unread-115`.
`offline-linux-check.log` is the original run and still names the old test.

## Reproduce & Verify

```sh
(cd research/work-items/RE-015-node115-info-api-built-closure && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-built-closure/verify.py --self-test
python3 -m unittest tests.test_info_api_built_closure_115 -v
```
