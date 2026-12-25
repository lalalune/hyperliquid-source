# RE-002-i11389-vendor-wave7: rayon & rayon-core/crossbeam-deque closures (Node #115)

- **Issue:** `#11389` (`vendored-crates` `.text` coverage)
- **Target:** Linux x86-64 Node #115 (`artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Dependency:** `foundation` / `vendored-crates` (`rayon 1.10.0`, `rayon-core 1.12.1`, `crossbeam-deque 0.8.5`, `indexmap 2.7.1`, `tikv-jemallocator 0.6.0` — 100% repo-vendored, zero new vendored crates)
- **Claim status:** Observation for ELF virtual address ranges, `.eh_frame` FDE boundaries, compiled machine-code bodies, relocation sites, and byte-comparison results; inference for stand-in type/function names. Static comparison only; the target binary is never executed.

## Result

Four net-new complete `.eh_frame` FDEs (**`+4,236 B`** total, **`3,895 / 4,236 B = 91.95%`** raw-equal, **`89`** ELF `SHT_RELA` relocations, **`0`** non-relocation byte differences, **`0`** live overlaps) match `rustc 1.95.0` release ThinLTO output built completely offline (`--offline --locked`, isolated empty `CARGO_HOME`, `#![forbid(unsafe_code)]`):

| ID | Node #115 VA Range | Bytes | Raw-Equal | Relocs | Diffs | Stand-In Instantiation |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-i11389-w7-rayon-helper-row112-29f8bc0` | `0x29f8bc0..0x29f8f33` | 883 | 821 (92.98%) | 15 | 0 | `rayon::iter::plumbing::bridge_producer_consumer::helper<IterProducer<Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>>` |
| `node115-i11389-w7-rayon-helper-row112-29fb660` | `0x29fb660..0x29fb9d3` | 883 | 822 (93.09%) | 15 | 0 | `rayon::iter::plumbing::bridge_producer_consumer::helper<IterProducer<Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>>` (twin) |
| `node115-i11389-w7-rayon-core-join-dropb-35c8800` | `0x35c8800..0x35c8cda` | 1,242 | 1,138 (91.63%) | 28 | 0 | `rayon_core::join::join_context` closure for `CollectResult<Vec<Option<DropErr112>>>` |
| `node115-i11389-w7-rayon-core-join-drop40-35c8ce0` | `0x35c8ce0..0x35c91ac` | 1,228 | 1,114 (90.72%) | 31 | 0 | `rayon_core::join::join_context` closure for `CollectResult<Drop40>` (`+0x10` drop field) |
| **Total** | **4 complete FDEs** | **4,236** | **3,895 (91.95%)** | **89** | **0** | **`bodies.bin` SHA-256 `f38443cd5402e62a4d9010a5b3d66d8a3fc017a93e6c56e0818e3fd3782e4ffc`** |

## Key Observations

- **`0x29f8bc0` & `0x29fb660` (883 B each):** Both are `rayon 1.10.0` `bridge_producer_consumer::helper` over `0x70`-byte rows (`[u8; 20]` key at `+0x00`, zero-checked `u64` fields at `+0x50` and `+0x68`), using `MapConsumer<FilterMapConsumer<ListVecConsumer>>` with `RawVec<[u8; 20]>::grow_one` resolved through `.got` from an upstream library crate (`u`) and `MapFolder::complete` out-of-line.
- **`0x35c8800` (1,242 B) & `0x35c8ce0` (1,228 B):** Both are `rayon-core 1.12.1` + `crossbeam-deque 0.8.5` `join_context` closures for `CollectResult<T>` with out-of-line `Worker::{push,pop}` and `Stealer::steal` (`weight.rs` CGU separation), differing in the element unwind drop shape (`Vec<Option<DropErr112>>` vs `0x28`-byte `Drop40` with unwindable drop field at `+0x10`).
- **Negative controls:** All `4/4` source negative controls (`row112_swap_zero_check_order_29f8bc0`, `row112_stride_0x70_to_0x78_29fb660`, `dropb_nounwind_drop_35c8800`, `drop40_size_40_to_32_35c8ce0`) and all `4/4` non-relocation byte-flip controls are rejected by `byte_progress.compare`.

## Reproduce

```sh
python3 -B -O research/work-items/RE-002-i11389-vendor-wave7/verify.py --check
python3 -B -O -m unittest tests.test_i11389_vendor_wave7_115
```
