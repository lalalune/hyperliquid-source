# RE-009 #3910 · Storage Reference Fixes (7 Windows, 136/140 Non-Cell Fields Equal)

Linux x86-64 node `#115`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
(`artifacts/node/115/hl-node`, `105,896,032` bytes), read strictly as data and
never executed. Addresses are ELF virtual addresses.

## Scope & Question

[RE-009-i3910-storage-reference-check](../RE-009-i3910-storage-reference-check/README.md)
audited every relocation operand of 97 storage windows against `#115` and
identified concrete harness errors (lines 45–54):

1. `0x1696b10 +0x24` and `0x1692ca0 +0x1e9` passed a dummy constant to the
   empty-file helper `0x1505a50` (`base::fu::touch`); `#115` passes the
   `#[track_caller]` `Location` `base/src/fu.rs:256:23` (`0x63fc108`), emitted
   by an inlined `touch_or_ignore` wrapper in `base/src/fu.rs`.
2. `0x5a007c0 +0x2bf` used `"db_home contains db_bundle {}"` and a stand-in
   `check_contains_db_bundle`; `#115` uses `"db_home contains db_bundle in path: {}"`
   (`0x44dbf5`), real `str::contains` (`0x59dbff0`), and a single generic
   `check_home` panic location `db/src/db_home.rs:85:13` shared with `0x44699c0`.
3. `0x422ebf0 +0x33` used the `"savep {}: {}"` text of its twin `0x422f670` and
   `&&str` `Display`; `#115` uses `"serde_json::from_str: {}: {}"` (`0x434554`)
   and `<String as Display>::fmt` (`0x41d5360`).

This packet builds a self-contained, 100% repo-vendored, `#![forbid(unsafe_code)]`
Rust harness ([harness/Cargo.toml](harness/Cargo.toml), linked with repo-vendored
`tikv-jemallocator =0.6.0` under `rustc 1.95.0 --offline --locked` and empty
`CARGO_HOME`), runs Rust behavioral unit tests for all three binaries, and grades
all 7 windows directly with
[RE-009-i3910-storage-reference-check/refs.py](../RE-009-i3910-storage-reference-check/refs.py)
and `tools/byte_progress.compare`.

## Results

| Window | Bytes | Symbol | Baseline (`reference-check`) | Fixed (this packet) | Remaining diffs |
|---|---:|---|---:|---:|---|
| `0x1692ca0` | 841 | `DbHub::checkpoint_shard` | 26 / 36 (+3 cell) | **33 / 36 (+3 cell)** | `0x3b` (`is_dir`), `0x163` (`create_checkpoint`), `0x230` (`ensure_dirs` closure); `0` `position` diffs |
| `0x1696b10` | 128 | `write_checkpoint_complete_marker` | 3 / 6 | **6 / 6 (100%)** | none |
| `0x1696b90` | 403 | `checkpoint_complete_marker` | 18 / 18 | **18 / 18 (100%)** | none |
| `0x1696db0` | 78 | `<RocksDbShard as Display>::fmt` | 6 / 6 | **6 / 6 (100%)** | none |
| `0x422ebf0` | 197 | `load_json` `serde_json::from_str` error closure | 8 / 12 | **11 / 12** | `0x72` (`drop_in_place<std::io::Error>` 173 B vs 209 B) |
| `0x44699c0` | 536 | `check_home::<1, EvmHome>` | 24 / 25 | **25 / 25 (100%)** | none |
| `0x5a007c0` | 825 | `check_home::<2, CoreHome>` | 36 / 37 (+1 cell) | **37 / 37 (+1 cell, 100% non-cell)** | none (1 writable `cell` static `0x64f06c0`) |
| **Total (7 windows)** | **3,008** | **7 windows** | **121 / 140 (+4 cell)** | **136 / 140 (+4 cell)** | **4 `other`, 0 `position`, 0 `callees`** |

Net improvement over `RE-009-i3910-storage-reference-check` (`96d33eee31`):
**+15 newly equal relocation fields** (`121 -> 136 / 140` non-cell fields;
`+21` over initial `1ca21f0ecc`), eliminating all **5 `position`** diffs and the
**`1 callees`** diff, with **5 / 7 windows (`0x1696b10`, `0x1696b90`,
`0x1696db0`, `0x44699c0`, `0x5a007c0`) at 100.00% (`92 / 92`) non-cell operand
equality**.

## Controls

- **3 compiled source negative controls** (`--features neg_touch_loc`,
  `--features neg_bundle_msg`, `--features neg_savep_msg`): re-introducing each
  fixed bug compiles cleanly and is immediately caught by `refs.py` (`0x1696b10+0x24`
  -> `position`, `0x5a007c0+0x2bf` -> `other`, `0x422ebf0+0x33` -> `other`).
- **4 pinned-record & byte-mutation controls**: flipping a non-relocation machine
  code byte in `bodies.bin` or tampering with `0x1696b10+0x24` line,
  `0x5a007c0+0x2bf` string, or `0x422ebf0+0x33` string is rejected by `verify.py`.
- **Rust unit tests (`cargo +1.95.0 test --release --offline --locked`)**: verify
  `checkpoint_complete_marker` naming, `check_home` pass/panic behavior and exact
  `"db_home contains db_bundle in path: {shard:?}"` panic strings for all three
  shards, `checkpoint_shard` missing-shard panic, and `load_json` valid-parse +
  `"serde_json::from_str: {path}: {e}"` error formatting.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-reference-fixes/verify.py --check --double-build
(cd research/work-items/RE-009-i3910-storage-reference-fixes && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_storage_i3910_reference_fixes_115 -v
```
