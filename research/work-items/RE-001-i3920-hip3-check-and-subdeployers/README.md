# RE-001 · Node #115 `dex-registry` HIP-3 Clearinghouse Check & `SubDeployers` Lookup FDEs

- **Issue / Component**: GitHub #3920 (`dex-registry`, `l1/src/dex_registry/*`).
- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, offline clean-room compilation, `#![forbid(unsafe_code)]`, zero external crates.io dependencies, zero byte transplantation.
- **Coordinate system**: ELF64 virtual addresses (`.text` section bounds cross-checked against `.eh_frame` `work/index/node-115-fde.tsv`).

## Bounded Question

Can independently authored Rust for (1) the three `Exchange<Aux>` HIP-3 clearinghouse check FDEs referencing `l1/src/dex_registry/clearinghouses.rs:17` (`0x648b9a8`) and (2) the two `SubDeployers` permission-lookup container callees (`0x35bf6c0` and `0x4552d70` from `RE-007-node115-dex-registry-closure/records.json`) reproduce the exact node #115 `.text` FDE bodies under `rustc 1.95.0`?

## Binary Observations & Structural Findings

1. **HIP-3 Clearinghouse Check Triad (`3 × 308 B = 924 B`, first-party `dex-registry`)**:
   - `0x2bee530..0x2bee664` (`Exchange(+0x7c8)` copy 1), `0x54c9810..0x54c9944` (`Exchange(+0x1338)`), and `0x54c9950..0x54c9a84` (`Exchange(+0x7c8)` copy 2).
   - Each divides `asset / 10_000` (`mul 0x346dc5d63886594b; shr 0xb`), bounds-checks `Clearinghouses::get_mut` (`l1/src/dex_registry/clearinghouses.rs:17`, stride `0x510`, panic `Location` `0x648b9a8`), checks `DexKind` niche (`+0x378 != i64::MIN`) and `flag_468` (`+0x468 != 0`) returning error tag `0x178`, calls helper `0x243fb20(&mut ch.field_4c8, &asset)`, triggers a `std::sync::LazyLock` (`Once::call_once_force` via GOT `0x64df9f0`) when true, and returns tag `0x1a2`.
   - Compiled with `rustc +1.95.0 --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj` against minimal `ext.rs` `--crate-type=rlib` (`Clearinghouse` layout).
   - **Result**: 3/3 relocation-qualified (`0` non-relocation byte diffs; `15` relocations / `60 B` per FDE; `248/308`, `253/308`, `253/308` raw-equal bytes).

2. **`SubDeployers` 23-Variant Nested Enum & Lookup Callees (`1,161 B`, `rust-alloc` — 100.00% raw-equal)**:
   - Disassembly of `0x35bf6c0..0x35bf830` (`368 B`) and `0x4552d70..0x4553089` (`793 B`) — called by `SubDeployers` permission check `0x469e170` — revealed the exact `Ord` discriminant lowering (`lea ecx, [r9 - 8]; cmp r9, 8; cmovb edi, 0xf`).
   - This proves `Hip3DeployActionVariant` is a **two-level nested enum**: `15` unit variants (`RegisterAsset..SetFundingClamps`, outer `Ord` `0..=14`, raw niche bytes `8..=22`) followed by `Star(StarAction)` (an `8`-variant nested enum, outer `Ord` `15`, raw niche bytes `0..=7`).
   - Compiling `L1Map<Hip3DeployActionVariant, BTreeSet<User>>` (`VecDeque` / `BTreeMap`) with `rustc +1.95.0 --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C lto=thin -C codegen-units=16 -C save-temps` produces:
     - `0x35bf6c0..0x35bf830` (`368/368 B` **100.00% raw-equal**, `0` relocations): `alloc::collections::btree::search::NodeRef::search_tree`.
     - `0x4552d70..0x4553089` (`793/793 B` **100.00% raw-equal**, `0` relocations): `alloc::collections::vec_deque::VecDeque::binary_search_by`.
   - Both sysroot monomorphizations are honestly tagged `dependency: "rust-alloc"` with `component: "dex-registry"` per `CONTRIBUTING.md`, so they do not inflate first-party component byte totals.

## Summary Table

| Window ID | VA Range | Bytes | Attribution | Raw-Equal B | Reloc B | Status |
| --- | --- | ---: | --- | ---: | ---: | --- |
| `node115-fp-i3920-hip3-check-2bee530` | `0x2bee530..0x2bee664` | 308 | first-party `dex-registry` | 248 | 60 | relocation-qualified |
| `node115-fp-i3920-hip3-check-54c9810` | `0x54c9810..0x54c9944` | 308 | first-party `dex-registry` | 253 | 60 | relocation-qualified |
| `node115-fp-i3920-hip3-check-54c9950` | `0x54c9950..0x54c9a84` | 308 | first-party `dex-registry` | 253 | 60 | relocation-qualified |
| `node115-i3920-subdeployers-search-tree-35bf6c0` | `0x35bf6c0..0x35bf830` | 368 | `rust-alloc` (`dex-registry`) | 368 | 0 | **100% raw-equal** |
| `node115-i3920-subdeployers-bsearch-4552d70` | `0x4552d70..0x4553089` | 793 | `rust-alloc` (`dex-registry`) | 793 | 0 | **100% raw-equal** |
| **Total** | **5 FDEs** | **2,085** | **3 first-party (924 B) + 2 `rust-alloc` (1,161 B)** | **1,915** | **180** | **5/5 verified (2/5 raw-equal)** |

## Negative / Corruption Controls

`rebuild.py --self-test` verifies 6 negative controls (all rejected):
1. Target binary SHA-256 mismatch.
2. `.eh_frame` FDE end-bound shift (`+1 B`).
3. Internal overlapping window injection.
4. Single-bit flip in a non-relocation opcode byte of `0x2bee530`.
5. Single-bit flip in raw-equal `0x35bf6c0`.
6. Relocation field offset shift (`+1 B`) on `0x2bee530`.

## Limitations & Next Step

- This batch leaves the `dex-registry` `identity` gate `false`.
- The `15` relocation slots per `308 B` first-party FDE remain masked here; caller `0x469e170` (`354 B`) and remaining `dex-registry` business/Location FDEs plus relocation placement across existing `dex-registry` windows are scheduled in subsequent #3920 batches.
- No captured binary was executed.

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3920-hip3-check-and-subdeployers/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_dex_registry_i3920_hip3_check_and_subdeployers_115.py
(cd research/work-items/RE-001-i3920-hip3-check-and-subdeployers && sha256sum -c MANIFEST.sha256)
```

## Integrated registry check

The staged coverage test stopped before reading the five windows with
`FileNotFoundError` for the absent scratch parent `work/i3920`. The test
now creates the parent on demand. It still stages a separate registry
and checks the three 308-byte first-party functions and both raw-equal
rust-alloc bodies. Moving these five rows before the Wave 20 block
preserved the original comparison objects and their relative order.
The census also includes the 307 Serde content visitor dependencies
(68,131 bytes) previously missing from the test totals.

Offline run starting without the scratch parent

```text
$ python3 -B tests/test_dex_registry_i3920_hip3_check_and_subdeployers_115.py -v
test_committed_artifacts_and_negative_controls (__main__.DexRegistryI3920Hip3CheckAndSubdeployers115Tests.test_committed_artifacts_and_negative_controls) ... ok
test_manifest_sha256 (__main__.DexRegistryI3920Hip3CheckAndSubdeployers115Tests.test_manifest_sha256) ... ok
test_staged_byte_progress_load_coverage (__main__.DexRegistryI3920Hip3CheckAndSubdeployers115Tests.test_staged_byte_progress_load_coverage) ... ok

----------------------------------------------------------------------
Ran 3 tests in 10.158s

OK
```
