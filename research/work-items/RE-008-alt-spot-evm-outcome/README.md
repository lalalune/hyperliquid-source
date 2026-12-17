# RE-008-alt-spot-evm-outcome — Node #115 Spot/EVM/Outcome State Decoders (Wave 13, Multi-CGU)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope:** Independently reconstructed `rmp_serde` 1.3.0 / `serde` 1.0.229 MessagePack state-decoder harness (`alt_state_decode`, Rust 1.95.0, `--target x86_64-unknown-linux-gnu`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, across `codegen-units=16, 8, 4, 1`, `0` `crates.io` registry dependencies) covering `Aqav2TokenInfo`, `Aqav2DailyInterestRecord`, `SendToEvmData`, `L1ToEvmErc20Transfer`, `EvmEscrowCounter`/`BucketCounter`, `LogData`, `AlloyLog`, `ReceiptWire`, `SpotMeta`, `SpotClearinghouse`, `SettledOutcomeHistory`, `TemplateTracker`, `OutcomeDeployerState`, `OutcomeTracker`, and `bytes`/`indexmap`/`hashbrown`/`rmp_serde` helpers.
- **Methodology:** Compiled offline with empty `CARGO_HOME`, zero `crates.io` registry entries (`[patch.crates-io]` pinned solely to vendored crates under `src/`), `#![forbid(unsafe_code)]` on both library crates (`l`, `u`) with a zero-C `_rjem_*` `GlobalAlloc` driver shim in `b/src/main.rs` matching `tikv-jemallocator` 0.6.0 call shapes, verified by `research/work-items/RE-008-alt-state-decoders/census.py` with full masked-byte equality, operand/callee/jump-table/vtable checks, and record-name attribution gating.

## Matched `#115` Windows Summary

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 117 | 159,855 | 151,356 |
| foundation | 46 | 37,283 | 34,640 |
| assets | 3 | 34,731 | 32,995 |
| rust-alloc | 31 | 32,327 | 30,693 |
| rust-core | 91 | 25,594 | 23,558 |
| exchange | 2 | 23,332 | 21,884 |
| evm | 1 | 7,075 | 6,739 |
| vaults | 1 | 353 | 319 |
| **Total** | **292** | **320,550** | **302,184** |

## Verification

- `python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-spot-evm-outcome --verify`
- `python3 -m unittest tests/test_alt_state_decoders_115.py`
- `python3 tools/byte_window_overlaps.py`
- `make verify`
