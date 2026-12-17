# RE-001-i3906-foundation-core-logic-wave2

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` compiled-byte reconstruction of **10**
previously uncovered first-party `foundation` (`base/src/*`) FDEs in Linux x86-64 node `#115`
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) for issue `#3906`.

## Scope & Results

- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain:** `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1`, `RUSTFLAGS="-C relocation-model=pic -C save-temps"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`.
- **Reconstructed FDEs (10 windows, 1,332 B total, 1,024 / 1,024 non-relocation bytes exact, 0 diffs, 77 relocations):**
  1. `0x14c5640..0x14c5685` (`69 B`, 1-to-1 unique): `base/src/lazy_mutex.rs` `drop_in_place::<LazyItem3>` (3x `Option<String>` drop glue called by `0x14c2a40`).
  2. `0x14c56b0..0x14c56e0` (`48 B`): `base/src/lazy_mutex.rs` `drop_in_place::<LazyItem2>` (2x `Option<String>` drop glue called by `0x14c2b50`).
  3. `0x1564120..0x156421d` (`253 B`, 1-to-1 unique): `base/src/u.rs:665:9` `crit_if_production!("prune_evm_checkpoints_if_tarred failed: {err:?}")`.
  4. `0x1564220..0x15642e2` (`194 B`, 1-to-1 unique): `base/src/u.rs` `std::thread::sleep(dur)` wrapper.
  5. `0x1569ed0..0x1569f0f` (`63 B`): `base/src/u.rs` `drop_in_place::<FourOptFiles>` (4x `Option<std::fs::File>` pipe descriptor drop glue).
  6. `0x15d6070..0x15d60a7` (`55 B`, 1-to-1 unique): `base/src/lu.rs` crash flush and `std::process::exit(1)` path.
  7. `0x15d8860..0x15d889f` (`63 B`): `base/src/lu.rs` `drop_in_place::<TwoExtPtrs>` (`Arc<T>` + `extern "C"` GOT drop).
  8. `0x15df8e0..0x15df915` (`53 B`): `base/src/lu.rs` `drop_in_place::<OuterZstInnerLocal>` (external GOT drop + local inner drop).
  9. `0x4780990..0x4780aa8` (`280 B`, 1-to-1 unique): `base/src/lu.rs:215:36` `lu::spawn("traffic_logger", true, ...)`.
  10. `0x47833c0..0x47834be` (`254 B`, 1-to-1 unique): `base/src/lu.rs:215:36` `lu::spawn("lz4_stats", true, ...)`.

## Verification

```bash
python3 research/work-items/RE-001-i3906-foundation-core-logic-wave2/verify.py --write --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_foundation_i3906_core_logic_wave2_115.py
python3 tools/verify_packets.py
```
