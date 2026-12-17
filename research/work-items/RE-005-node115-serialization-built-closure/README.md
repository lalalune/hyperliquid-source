# RE-005 Node #115 Serialization (`bincode_fork`) Built-Gate Scope Closure

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Audited commit:** `c52f59e75a4455cdced80bdf64be2ce1fcabd678`
- **Host / Toolchain:** `Linux 7.0.0-44-generic x86_64` / `rustc 1.95.0 (59807616e 2026-04-14)`

## Summary of Offline Verification

All **29/29** Rust crates listed under `serialization` in `research/components.json` (including `src/node115-four-word-prefix`, `src/node115-varint-size-state`, `src/node115-asset-metadata-encoder`, `src/node115-rlp-flag-pair`, `src/node115-bincode-container-codec`, and `src/bincode-fork`) build and pass `cargo +1.95.0 test --offline --locked` under a clean empty `CARGO_HOME` with **0** `crates.io` registry dependencies across all 29 `Cargo.lock` files (**292 tests passed, 0 failed**).

Verbatim Linux x86-64 output is recorded in `offline-linux-check.log` and structured in `summary.json`.

## `src/bincode-fork` Wire-Codec Scope Closure

`src/bincode-fork` (3882 LOC across 9 modules: `abci.rs`, `calendar.rs`, `config.rs`, `de.rs`, `enc.rs`, `error.rs`, `forward.rs`, `lib.rs`, `peers.rs`; linked directly in `src/hl-node/Cargo.toml`) implements the full node #115 bincode wire-codec surface with **0** `todo!`, `unimplemented!`, or `OtherVariant` placeholders:

- `config.rs`: varint integer encoding, size limits, and wire-mode configuration
- `enc.rs` and `de.rs`: complete primitive, varint, slice/byte-vector, sequence, map, and structured wire encoders/decoders
- `error.rs`: exact decode/encode error variants and truncation/limit diagnostics
- `abci.rs`, `calendar.rs`, `forward.rs`, `peers.rs`, `lib.rs`: ABCI stream/hash, block calendar/parent, replay forward/status, peer set, and client request/response codecs (96 passing tests in `src/bincode-fork` alone, including `adversarial_wire_115.rs` and `codec_boundaries.rs`).

## Reproduction

```bash
python3 research/work-items/RE-005-node115-serialization-built-closure/verify.py
python3 -m unittest tests/test_serialization_built_closure_115.py -v
```
