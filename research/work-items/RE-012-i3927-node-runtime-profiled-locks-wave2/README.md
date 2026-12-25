# RE-012-i3927-node-runtime-profiled-locks-wave2

Independent Rust 1.95.0 (`#![forbid(unsafe_code)]`, 100% repo-vendored offline `--locked`)
reconstruction of two uncovered profiled `RwLock` read-closure FDEs in Linux x86-64
**hl-node #115** (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Part of `#3927` (`node-runtime`).

## Covered FDEs (`+4,420 B` net-new `.text`, `0` non-reloc diffs, `2/2` CFI + LSDA exact)

| Window ID | Component | VA Range | Bytes | Relocs | Semantics |
| --- | --- | --- | ---: | ---: | --- |
| `node115-fp-i3927-profiled-lock-state64-clone-4fbcb40` | `node-runtime` | `0x4fbcb40..0x4fbd40a` | `2,250` | `53` | Profiled `RwLock<State64>` read closure (`scope` + `timed_rwh`) cloning 64-byte `L1Map`-bearing state (`+0x00` `u64`, `+0x08` `f64`, `+0x10` `L1Map`, `+0x30` `f64`, `+0x38` `u64`, cloning `d`, `map`, `c`, `a`, `b`). |
| `node115-fp-i3927-profiled-lock-map-project-4fbe360` | `node-runtime` | `0x4fbe360..0x4fbebda` | `2,170` | `51` | Profiled `RwLock<MapState56>` read closure (`scope` + `timed_whr`) projecting `L1Map<[u8; 20], Val20>` (`0x28`-byte entries) via `.iter().map(\|(k, v)\| (*k, v.field))` -> `Vec` -> `L1Map<[u8; 20], u32>`. |

## Verification

- Rebuilds from `harness/` using `rustc 1.95.0` with an empty `CARGO_HOME`, `--offline --locked`, and repo-vendored `parking_lot 0.12.3` (8 packages total).
- Verifies deterministic double-build bit-identical `bodies.bin` and `records.json`.
- Verifies `0` non-relocation byte differences via `tools/byte_progress.compare()`, `100%` `.eh_frame` CFI program + `zPLR` augmentation equality, and `100%` LSDA byte-equality against `artifacts/node/115/hl-node`.
- Runs `cargo test --offline --locked --bin profiled_locks_wave2` (`3 passed; 0 failed`).
- Runs source mutation negative controls (`sample_divisor_49`, `sample_or_condition`) and non-relocation byte flip negative controls, requiring every control to fail verification.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3927-node-runtime-profiled-locks-wave2/verify.py --check --double-build --controls
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_node_runtime_i3927_profiled_locks_wave2_115.py -v
```
