# RE-001-node115-arc-drop-slow-5a8cdb0

Static binary witness and clean-room `rustc 1.95.0` reconstruction for node `#115` FDE `0x5a8cdb0..0x5a8cf3b` (`395 B`), `alloc::sync::Arc<T>::drop_slow` for a `0x6f8`-byte (`ArcInner` `0x708`-byte) dual-observer state structure.

## Target Identity & Provenance

- **Binary:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x5a8cdb0..0x5a8cf3b` (`395 B`, file offset `0x5a8bdb0`)
- **Unwind metadata:** FDE index `128263`, FDE VA `0x13aaf28`, CIE VA `0x103d604`, LSDA VA `0x3eb128` (`52 B`: `ff9b2d012628058b02006706bc02007405b70200800105b20200d50105860200aa0236850301e0022b00007f0000000000000000`)
- **Target body SHA-256:** `df9d6bc16ec87c7b137b1c4b07e0309e05a755f232408455cbb72223ad470b5f`
- **Overlap check:** `0` overlap in `research/catalogue/byte-coverage.json`, `research/byte-windows.json`, `research/byte-windows/*.json`, `research/work-items/*`, and `tests/*` on `origin/main` (`9f528501e2`).

## Clean-Room Reconstruction & Comparison

Zero-external-crate `rustc 1.95.0 (59807616e 2026-04-14)` workspace harness (`reg` and `app` with `#![forbid(unsafe_code)]`, plus minimal `jem` `GlobalAlloc` shim matching `tikv-jemallocator 0.6.0` for object-only comparison without linking; profile `opt-level = 3, overflow-checks = true, lto = "thin", codegen-units = 16`):

- **Extent:** exact `395 / 395 B`
- **Non-relocation equality:** **`327 / 327 B` (`100.00%`)**, `non_relocation_difference_offsets = []`, `relocation_qualified = true`
- **Raw byte equality:** `337 / 395 B` (`68 B` across `17` 4-byte PC-relative relocations)
- **Relocation resolution:** **`17 / 17` exact** (`7` `_rjem_sdallocx` GOT calls -> `0x64df4a0` -> `0x635de30`, `2` cross-crate `LockReg::drop` GOT calls -> `0x64e1088` -> `0x15516f0`, `4` `ObserverLock::drop` calls -> `0x5a39fb0`, `LargeMap::drop` -> `0x5245460`, `RollingWriter::drop` -> `0x5a4d200`, unwind `drop_in_place<Option<OptRecord>>` -> `0x5a5b1e0`, `_Unwind_Resume` -> `0x63f0a50`, `panic_in_cleanup` -> `0x64df4c0`)
- **Exception table (LSDA):** **`52 / 52 B` (`100.00%`)** byte-identical to node `#115` `.gcc_except_table` at `0x3eb128`

## Offline Verification

```sh
python3 -B research/work-items/RE-001-node115-arc-drop-slow-5a8cdb0/verify.py --controls
python3 -B research/work-items/RE-001-node115-arc-drop-slow-5a8cdb0/verify.py --rebuild --controls
(cd research/work-items/RE-001-node115-arc-drop-slow-5a8cdb0 && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests/test_arc_drop_slow_5a8cdb0_115.py
```
