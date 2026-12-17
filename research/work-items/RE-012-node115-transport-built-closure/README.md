# RE-012 Node #115 Transport (`net_utils`) Built-Gate Scope Closure

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Base commit:** `c52f59e75a4455cdced80bdf64be2ce1fcabd678`
- **Host / Toolchain:** `Linux 7.0.0-44-generic x86_64` / `rustc 1.95.0 (59807616e 2026-04-14)`

## Summary of Linux x86-64 Offline Verification

All **19/19** Rust crates listed under `transport` in `research/components.json` (including `src/node115-ipv6-groups`, all LZ4/TCP/H2/frame micro-crates, and `src/net-utils` under both default features and `--all-features`) build and pass `cargo +1.95.0 test --offline --locked` on native Linux x86-64 under a clean empty `CARGO_HOME` with **0** `crates.io` registry dependencies (**550 tests passed, 0 failed**, including 243/243 passing in `src/net-utils --all-features`).

## `src/hl-node` Async Feature Wiring

`src/hl-node/Cargo.toml` enables `net-utils` features `["async-tcp", "channels", "peer-stream"]` resolved entirely through offline vendored crates under `src/net-utils/vendor/` and `src/node115-base/vendor/` (**0** `crates.io` registry entries in `src/hl-node/Cargo.lock`), verified by `src/hl-node/tests/net_utils_async.rs` and clean-`CARGO_HOME` `cargo +1.95.0 test --offline --locked` (**276 tests passed, 0 failed**).

Verbatim Linux x86-64 output is recorded in `offline-linux-check.log` and structured in `summary.json`.

## Reproduction

```bash
python3 research/work-items/RE-012-node115-transport-built-closure/verify.py
python3 -m unittest tests/test_transport_built_closure_115.py -v
```
