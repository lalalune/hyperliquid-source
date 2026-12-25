# RE-009 #3910 Wave 3 · Closing `snapshot-drops`, `route-release`, and shared storage callees

- **Component:** `storage` (Issue `#3910`, Wave C reference-fix burndown)
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed strictly as data; never executed).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--release`, `lto = "thin"`, `overflow-checks = true`, 100% repo-vendored crates with empty `CARGO_HOME`, `--offline --locked`.
- **Scope:** Standalone evidence packet. Does not edit `research/byte-windows*.json`, `docs/PROGRESS.md`, `docs/COMPONENTS.md`, or `RE-009-i3910-storage-reference-check/{records,added}.json`.

## Summary

This Wave 3 packet closes **7 remaining rows** in `RE-009-i3910-storage-reference-check/differences.tsv` across **7 windows** — bringing **`0x2480b30`**, **`0x24832e0`**, and **`0x2ddea30`** to **100.00% (`0` diffs)** — and establishes **7 direct storage callee windows** at **100.00% (`0` diffs)** across **14 windows (`4,393 B`, `148 / 158` non-cell references equal, `10 / 14` windows at `100.00%`, `0` `position` diffs, `0` `callees` diffs)**:

| Sub-harness | Window | Size | Role | Baseline -> Wave 3 | Status |
|---|---:|---:|---|---|---|
| `snapshot-drops` (`cgu=3`) | `0x2480b30` | `194 B` | `drop_in_place<BTreeMap<String, Swap<Elem208>>::IntoIter>` | `6/7 -> 7/7` | **100.00%** (closes `differences.tsv`) |
| `snapshot-drops` (`cgu=3`) | `0x24832e0` | `194 B` | `drop_in_place<BTreeMap<String, Swap<Elem200>>::IntoIter>` | `6/7 -> 7/7` | **100.00%** (closes `differences.tsv`) |
| `snapshot-drops` (`cgu=3`) | `0x2428410` | `952 B` | `drop_in_place<Swap<Elem208>>` (direct callee of `0x2480b30`) | `26/26` | **100.00%** |
| `snapshot-drops` (`cgu=3`) | `0x2428930` | `952 B` | `drop_in_place<Swap<Elem200>>` (direct callee of `0x24832e0`) | `26/26` | **100.00%** |
| `snapshot-drops` (`cgu=3`) | `0x230af10` | `297 B` | `drop_in_place<Node168>` (recursive snapshot tree node drop) | `11/11` | **100.00%** |
| `route-release` (`cgu=3`) | `0x2ddea30` | `153 B` | `drop_in_place<Route<Rows72>>` (`+0x2c` real `Arc<RocksDb>::drop_slow`) | `7/8 -> 8/8` | **100.00%** (closes `differences.tsv`) |
| `route-release` (`cgu=3`) | `0x51b2d90` | `153 B` | `drop_in_place<Route<Rows48>>` (closes `+0x2c` `0x1697b60`) | `5/8 -> 6/8` | `+1` closed (`360 B` writer drop open) |
| `route-release` (`cgu=3`) | `0x5b0a510` | `153 B` | `drop_in_place<Route<...>>` (closes `+0x2c` `0x1697b60`) | `3/8 -> 4/8` | `+1` closed (`360 B` writer + tree drop open) |
| `route-release` (`cgu=3`) | `0x5b0d4b0` | `153 B` | `drop_in_place<Route<Rows48>>` (closes `+0x2c` `0x1697b60`) | `5/8 -> 6/8` | `+1` closed (`360 B` writer drop open) |
| `route-release` (`cgu=3`) | `0x5b27940` | `153 B` | `drop_in_place<Route<Rows48>>` (closes `+0x2c` `0x1697b60`) | `5/8 -> 6/8` | `+1` closed (`360 B` writer drop open) |
| `route-release-db` (`cgu=6`) | `0x1697b60` | `409 B` | `Arc<RocksDb>::drop_slow` (real `rocksdb::DB` + `OwnedDbDir`) | `20/20` | **100.00%** |
| `shared-callees` (`cgu=2`) | `0x26e2a80` | `430 B` | `base64 0.20.0` `encoded_input` (shared helper for archive-block) | `15/15` | **100.00%** |
| `shared-callees` (`cgu=2`) | `0x231e050` | `142 B` | `RawVecInner::do_reserve_and_handle` (unspecialized generic layout) | `3/3` | **100.00%** |
| `shared-callees` (`cgu=2`) | `0x43034f0` | `58 B` | `anyhow::__private::format_err` (`anyhow 1.0.86`) | `3/3` | **100.00%** |

## Root causes resolved

1. **`snapshot-drops` (`0x2480b30`, `0x24832e0`):** In `RE-009-node115-storage-4of4-dec24-raw-equal-wave3`, keeping a standalone `Box::new(Vec<Elem>)` in `keep()` prevented LLVM from inlining `drop_in_place<Vec<Elem>>` into `drop_in_place<Swap<Elem>>`, leaving `Swap` drop at `187 B` instead of `#115`'s `952 B` (`0x2428410` / `0x2428930`). Removing that synthetic standalone `Vec<Elem>` user at `codegen-units = 3` inlines `Vec<Elem>` drop into `Swap` (`952 B`, `26/26 = 100.00%`) while preserving `BTreeMap::IntoIter` drop (`7/7 = 100.00%` on both `0x2480b30` and `0x24832e0`).
2. **`route-release` (`0x2ddea30`, `0x51b2d90`, `0x5b0a510`, `0x5b0d4b0`, `0x5b27940`, `0x1697b60`):** `RE-009-i3910-storage-dec24-route-release` used a stub `Db` whose `Arc::drop_slow` was `201 B` instead of `#115`'s `409 B` (`0x1697b60`). Replacing the stub with real `db::rocks_db::RocksDb` (`rocksdb 0.21.0` via the pre-generated `rocks-sys` bindings from Wave 2 + `OwnedDbDir` from `checkpoint-group`, zero duplicated sources and zero C++ build) closes `+0x2c` across all five route-release windows and brings both `0x2ddea30` (`8/8`) and `0x1697b60` (`20/20`) to `100.00%`.
3. **Shared direct storage callees (`0x26e2a80`, `0x231e050`, `0x43034f0`):**
   - `0x26e2a80` (`430 B`): sharing one internal `#[inline(never)] fn encoded_input(&[u8]) -> String` across multiple callers lets LLVM fold `base64::STANDARD` into `encode_engine` and drop the external `sret` `%rax` copy (`433 B -> 430 B`, `15/15 = 100.00%`).
   - `0x231e050` (`142 B`): reserving `Vec<T>` across multiple layouts (`u8`, `u64`, `[u8; 1025]`, `[u64; 2]`) prevents ThinLTO layout specialization (`114/117/127 B -> 142 B`, `3/3 = 100.00%`).
   - `0x43034f0` (`58 B`): real `anyhow 1.0.86` `anyhow::__private::format_err` exercised on both static and formatted `Arguments` (`3/3 = 100.00%`).

## Verification & Controls

- **Read-only `--check` & `--self-test`:** Verifies all 14 records via `RE-009-i3910-storage-reference-check/verify.py check()` and `tools/byte_progress.py compare()`, plus 4 mutation controls (1-bit body flip outside relocations, corrupted destination, swapped `other -> code` class, corrupted masked SHA-256).
- **Read-only `--rebuild`:** Clean offline `rustc 1.95.0` rebuilds with empty `CARGO_HOME` and `--offline --locked` matching `bodies.bin` bit-for-bit, **6/6 Rust unit tests** (`snapshot-drops` 2, `shared-callees` 3, `route-release` 1), and **3/3 compiled source negative controls** (`ctl_split_vec_drop`, `ctl_fake_db`, `ctl_single_layout`). `tests/test_storage_i3910_reference_fixes_wave3_115.py` asserts SHA-256 + `st_mtime_ns` immutability across `--rebuild`.

## Reproduce

```sh
p=research/work-items/RE-009-i3910-storage-reference-fixes-wave3
python3 -O -B "$p/verify.py" --self-test
python3 -O -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -O -B -m unittest -v tests/test_storage_i3910_reference_fixes_wave3_115.py
```

Recorded offline log: [offline.log](offline.log).
