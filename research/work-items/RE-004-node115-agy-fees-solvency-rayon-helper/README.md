# RE-004 Node #115 Fees Solvency Rayon Helper (`0x3ebfdb0`)

## Target

- Artifact: `artifacts/node/115/hl-node` (Linux x86-64 ELF)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Function FDE: `[0x3ebfdb0, 0x3ec0251)` (`1,185` bytes)
- Component: `fees` (`RE-004-node115-fees-mapped-inventory`)

## Established Semantics

Parallel range-producer split/join helper `rayon::iter::plumbing::bridge_producer_consumer::helper` instantiated over `rayon::range::IterProducer<u64>` feeding the fee solvency search pipeline (`MapConsumer` -> `FilterMapConsumer` -> `FindConsumer<Option<Failure>>`).

- Splits the `1..=10_000_000u64` notional search range across Rayon workers via `rayon_core::join::join_context` / `in_worker` when `len > 1` and splits remain, or drives the sequential `FilterMapFolder::consume` (`0x3876290`) leaf.
- Built offline (`CARGO_HOME=<empty>`, `--offline --locked`, 0 `registry+` Cargo.lock entries) with Rust 1.95.0 (`edition = "2024"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 8`, `-Csymbol-mangling-version=v0 -Cllvm-args=-threads=4`) using repo-vendored `rayon 1.10.0` and `rayon-core 1.12.1`.

## Verification

- `python3 research/work-items/RE-004-node115-agy-fees-solvency-rayon-helper/verify.py --rebuild`
- Exact `1,185 / 1,185` bytes; `1,137 / 1,137` fixed bytes equal outside `12` bound ELF relocations (`0` non-relocation diffs), deterministic across two independent clean builds, and all `1,137` fixed-byte flips, `12` relocation drops, and truncation negative controls rejected.
