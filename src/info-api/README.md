# `info-api` (node #115)

Clean-room MIT Rust integration crate for Hyperliquid node #115's `info_server` (`info-api`) component.

## Target

- Artifact: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Binary evidence packet: `research/work-items/RE-015-node115-info-api-crate/`

## Integrated Scope

- **All 7 observed `info_server/src/*.rs` source paths** (`abci_state_info_handler.rs`, `f_types/position.rs`, `handle_request.rs`, `handler.rs`, `router.rs`, `save_l4_snapshots.rs`, `user_ip.rs`) and 43 `.data.rel.ro` panic `Location` records.
- **Complete 55-variant `InfoRequest` schema** (`0x643a9e0` `.data.rel.ro` variant table, `0x2744200` deserializer, `0x273bf30` serializer with jump table `0x5f45d0`), plus the 2-variant `FileSnapshotRequest` (`referrerStates`, `l4Snapshots` at `0x643ad50`).
- **Strict JSON request `"type"` extraction & error positioning** wired to `node115-json-string-scanner` and `node115-json-error-position`.
- **HTTP handler, timing, snapshot-guard, and future-state invariants** from `0x2e3ed10`, `0x29698d0`, `0x2979780`, `0x2a52620`, and `0x2a3ceb0`.
- **Position display values**: `position::project_position_values` computes optional entry price, signed size, absolute position value and unrealized PnL for a selected perpetual asset row.
- **Position integer prefix & liquidation candidate scan** (`f_types/position.rs`) integrating `node115-position-integer` semantics with `node115-risk-candidate-scan`.
- **Replica JSON response emission & L4 snapshot options** wrapping `node115-replica-response-json` and `save_l4_snapshots.rs`.

- **Delegator summary response** serializes three supplied amounts with ten decimal places before trimming and writes the pending count as an unsigned JSON number. [Captured serializer and compiler comparison](../../research/work-items/RE-015-node115-delegator-summary-json/README.md).
- **Vault summaries response** writes the supplied records as one JSON array in the native field order: escaped name, 0x-prefixed lowercase addresses, trimmed ten-place `tvl` text, boolean, tagged `relationship` with ordered child addresses, and unsigned creation time. [Request binding and serializer evidence](../../research/work-items/RE-012-node115-vault-summaries-response/README.md).
- **Vault summaries cache** returns clones of the cached records whose leader equals the requested address or, without a leader, whose creation time is at least the wall clock less two hours. The cache is rebuilt only when the vault count changes, and each rebuilt record's `tvl` is the vault equity divided by 10^6. [Cache read, builder and emulated vectors](../../research/work-items/RE-012-node115-vault-summaries-cache-read/README.md).

## Verification

```sh
CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
CARGO_BUILD_JOBS=4 cargo clippy --offline --locked --manifest-path src/info-api/Cargo.toml --all-targets -- -D warnings
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_info_api_crate_115 -v
```
