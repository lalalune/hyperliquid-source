# RE-001 (#3920): Node #115 `dex-registry` Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `dex-registry` (`l1/src/dex_registry/*`, issue `#3920`)
- Gates: `mapped=true`, `built=true`, `behavior=true`, `identity=false` (unchanged; this batch closes relocations on existing matched windows and does not flip `identity`)

## Scope

Strictly disjoint from Batch 1 (`RE-001-i3920-hip3-check-and-subdeployers`, 5 new FDEs) and from the 80 `serialize-*` windows (reserved for Batch 3). Covers all **209** existing first-party non-serialize `dex-registry` windows in `research/byte-windows.json` across six pinned censuses (`87,639 B`, `1,095` open relocations):

1. `RE-001-node115-first-party-debug-wave1-census` (`36` `Visitor::expecting` windows)
2. `RE-001-node115-first-party-byte-census` (`84` windows: `33` `Visitor::expecting` + `51` `visit_str` RMP/JSON)
3. `RE-001-node115-first-party-serde-thinlto-census` (`22` `visit_bytes` windows)
4. `RE-001-node115-first-party-serde-wave2-census` (`15` `visit_bytes` windows)
5. `RE-001-node115-first-party-serde-wave3-census` (`21` `visit_bytes` windows)
6. `RE-001-node115-first-party-wave5-consolidation` (`31` core `dex-registry` business-logic windows)

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 **before reading any target `dex-registry` `.text` displacement bytes**:

1. **Whole-description `.rodata` literal matching (`rodata_expecting`)**: Unique singleton `.rodata` matches for `Visitor::expecting` diagnostic strings (`60` windows; `12` multi-copy `Hip3ApprovedUserState` / `SubDeployers` / `SetSubDeployerInput` windows honestly skipped).
2. **Blind `.rodata` PC-relative jump-table scanning (`rodata_jtable`)**: Scans 4-byte-aligned `.rodata` tables whose cells land solely on valid unlinked Capstone instruction boundaries using the switch-bound immediate (`78` jump tables).
3. **`.data.rel.ro` `&[&str]` slice-table lookup (`dr_slice_table`)**: Recovers `&[&str]` variant/field tables via `.rela.dyn` `R_X86_64_RELATIVE` entries from each visitor's published string list (`106` slots).
4. **Pure ELF `.dynsym`/`.rela.dyn` GOT inversions (`elf_glob_dat_bcmp`, `elf_got_*`)**: Resolves `bcmp` directly from `.dynsym` + `.rela.dyn` `R_X86_64_GLOB_DAT` (`0x64df9f8`), and resolves `core::panicking::panic_bounds_check`, `core::option::unwrap_failed`, `core::result::unwrap_failed`, and `core::panicking::panic_in_cleanup` directly by inverting `.got` `R_X86_64_RELATIVE` entries for their matched `rust-core` windows (`100` slots).
5. **Strictly held-out non-`dex-registry` witnesses (`nv_*`)**: Collects runtime witnesses solely from `component != "dex-registry"` windows for `sdallocx`, `from_utf8_lossy`, `_Unwind_Resume@PLT`, `L1Err` vtable -> `"called Result::unwrap()..."` pairing, and `(fmt, field|variant, region)` Serde error helpers (`369` slots).
6. **Unlinked Capstone match-arm decoding (`rodata_cst16_arm`, `tab_str_ptr_arm`)**: Decodes variant index `k` directly from unlinked `mov word ptr [rdi/rbx], (k<<8)|9` (RMP) / `mov byte ptr [rax/rbx+1], k` (JSON) return stores and SIMD load shapes, resolving unique 16-byte-aligned `.rodata.cst16` chunks (`0x44f000..0x458000`) and `VARIANTS[k]` string pointers (`rela[tab_va + 16*k]`) for `bcmp` arms (`201` slots).
7. **ELF `.data.rel.ro` `Location` & `L1Err` vtable derivation (`wave5_*`)**: Resolves globally unique `l1/src/dex_registry/{perp_dex.rs:29:29, perp_dex.rs:34:33, clearinghouses.rs:11:29}` `Location` structs, 2/3-copy `l1/src/books.rs:{14:16, 19:47}` `Location` structs by region, and the two `L1Err` `Debug` vtables (`size=0x70, align=0x10`) with their embedded `+0x0` `drop_in_place<L1Err>` pointers (`152` slots).

## Measured Results

- **Upgraded windows**: `197 / 209` (`87,339 B`, `0` new coverage extent, `0` dependency drift)
- **Newly 100% raw-equal first-party `dex-registry` FDEs**: **`180`** (`84,615 B`, `relocations: null`)
- **Partial windows (honestly left open)**: `17` (`14` ambiguous `&self`/`&mut self` `Location` pairs with `1` slot open each + `3` `book_summary_232` windows with `1` unwitnessed direct call open each = `17` surviving relocations)
- **Skipped windows**: `12` (`debug-wave1` multi-copy `Visitor::expecting` strings)
- **Placed relocations**: **`1,066 / 1,066`** proposed (`0` mismatches), **`+4,111` raw-equal bytes** (`83,164 -> 87,275 / 87,339 B`, `99.93%` raw-equal across upgraded windows)

## Negative Controls & Verification

- **+8-byte shift controls**: `1,066 / 1,066` rejected
- **+4-byte jump-table shift controls**: `78 / 78` rejected
- **1-bit non-relocation flip controls**: `197 / 197` rejected (captured in `rejected.bin`)
- **Zeroing reversibility**: `197 / 197` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction**:
  - `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3920-dex-registry-relocations/rebuild.py --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_dex_registry_i3920_relocations_115.py`
  - `(cd research/work-items/RE-001-i3920-dex-registry-relocations && sha256sum -c MANIFEST.sha256)`

### Canonical Input Selection Repair

- Base: `f62b66a1daa20ef7f8ccf9348310fead150a3c91`; code-validation head: `f75e04a7b970c2b990d0acd7ea8a8c93ef003fe6`.
- Baseline `--check` failed with `placed.bin differs from deterministic rebuild`: the old filter mixed the outer row's current `component` with the unwrapped original census evidence. Three canonical rows reclassified as `action-wire` were dropped, selecting `208` instead of `209` inputs.
- The repair keys the six digest-pinned census documents by `(start, end)` and selects their original registry lineages in registry order. It verifies the #115 target, evidence/source paths, source offset, target/source body hashes, and relocation contents, and rejects missing, duplicate, or mismatched lineages.
- Linux x86-64 validation with Capstone `5.0.7`: `--check` passed with `197/209` upgraded, `180` full raw-equal, `1,066/1,066` placements, and every existing control passing; all `4` focused unit tests passed, including reclassification and corruption controls. `comparison.json`, `placed.bin`, and `rejected.bin` remain byte-identical.
