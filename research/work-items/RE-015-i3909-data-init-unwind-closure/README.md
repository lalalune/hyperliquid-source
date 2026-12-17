# RE-015: Node #115 `constants` Full-Scope Data, Initialization, GOT, Relocation & Unwind Closure Audit

- **Task / Issue**: `RE-015` / GitHub #3909 (`constants` component acceptance)
- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)

## Summary

Provides an independently reproducible, byte-exact audit of every non-`.text` layout, static-initialization, dynamic-relocation, GOT, PIC jump-table, and `.eh_frame`/`.gcc_except_table` LSDA unwind surface owned by `constants` in `hl-node` #115, together with a complete 100.00% byte partition of the `global_constants` CGU (`0x1772f80..0x1778ad7`) and its `.data.rel.ro` block (`0x6410ce8..0x6411450`):

1. **100.00% `global_constants` CGU `.text` Byte Partition (`0x1772f80..0x1778ad7`, `23,383 B`, `0` unaccounted)**:
   - `40` `.eh_frame` FDEs (`23,050 B`) + `39` pure `0xCC` INT3 alignment-padding gaps (`333 B`).
   - `38 / 40` CGU FDEs matched (`12 / 12` first-party `global_constants` FDEs + `26 / 26` dependency-tagged CGU FDEs).
   - **Residual third-party gap (honestly reported)**: `2 / 40` CGU FDEs (`173 B` = `0.75%` of CGU FDE bytes) are third-party `z_vendor/serde_json` `Deserializer<SliceRead>` helpers (`0x1775ee0` `102 B` `peek_error` + `0x1776c20` `71 B` `error`), and `12` masked `Location` relocations (`0x1773070` [3] + `0x17771b0` [9]) point to `z_vendor/serde_json/src/{de,read}.rs` records.
2. **Full `constants` Code Scope (`72` FDEs, `42,141 B`) & Consumer Exhaustiveness**:
   - `40` `global_constants` CGU FDEs + `1` `Chain::fmt` (`0x1778c60`, `106 B`) + `29` cross-CGU `Chain`/`SpotMarkKind`/`AwsName` codecs (`18,810 B`) + `2` `STATIC_CONFIG` consumer FDEs (`0x15474d0` `89 B`, `0x1568d80` `86 B`).
   - Exhaustive `.text` scan verifies **188** unique FDEs referencing `STATIC_CONFIG@GOT` (`0x64e0918`) and **1** unique FDE (`0x15474d0`) referencing the 79-entry `f64` scheduled-factor table (`0x4671d0`), with zero remaining unmatched pure-`constants` consumer FDEs.
3. **`.eh_frame` FDE/CIE & `.gcc_except_table` LSDA Unwind Closure**:
   - All **72 / 72** `constants`-scope FDEs verified in `.eh_frame` (FDE VA, CIE VA, `rust_eh_personality` slot, exact `[start, end)` bounds).
   - All **25 / 25** non-null `.gcc_except_table` LSDAs decoded via DWARF call-site tables (**104** call-sites, **55** landing pads), confirming 100% of call-site intervals and landing pads lie strictly inside `[pc_begin, pc_end)` and land on exact Capstone-verified x86-64 instruction boundaries.
4. **`.rodata` Verification**:
   - `0x4671d0` (`632 B` = 79 × `f64` scheduled-factor table: `1.0` for 18 `AwsName` variants, `5.0` for 61) verified byte-for-byte.
   - All **27** `.rodata` PIC jump tables referenced across the 72 `constants` FDEs verified entry-by-entry against Capstone instruction boundaries inside each owning FDE.
5. **100.00% `global_constants` CGU `.data.rel.ro` Byte Partition (`0x6410ce8..0x6411450`, `1,896 B`, `0` unaccounted) + Cross-CGU Tables**:
   - `25` contiguous segments: 79-entry `AwsName` `(&str)` table (`0x6410ce8`, `1,264 B`), `6` CGU vtables (including `LazyLock<StaticConfig>` 40 B vtable `0x6411220` `[None, 8, 8, 0x1774c80, 0x1774bf0]`), `5` first-party `global_constants` `Location`s (`aws_name.rs:295:{44,68}`, `aws_name.rs:213:29`, `static_config.rs:{24:9,61:17}`), `2` std `once.rs:219:{20,49}` `Location`s, and `11` `z_vendor/serde_json` `Location`s.
   - All **9** cross-CGU `.data.rel.ro` `(&str)` slice tables verified via `.rela.dyn` `R_X86_64_RELATIVE`: 2 × 79-entry `AwsName` (`0x63f8788`, `0x6410ce8`), 4 × 4-entry `ChainName` (`0x63f8748`, `0x6437328`, `0x64915a8`, `0x64b0908`), 3 × 3-entry `SpotMarkKind` (`0x642d150`, `0x6479be0`, `0x64a7c68`).
6. **`.data` / `.bss` / `.got` Static-Init vs Runtime-State Separation**:
   - `STATIC_CONFIG` at `.data` `0x64f06c0..0x64f0718` (`88 B`, `0 B` in `.bss`): exact file-backed raw bytes (`80 × 0x00` + `03 00 00 00` [`Once::INCOMPLETE`] + `4 × 0x00`) and single `.rela.dyn` `R_X86_64_RELATIVE` at `+0x00 -> 0x17785f0` (`StaticConfig::load`), separated cleanly from runtime heap-allocated `String` fields and atomic `Once` transition `3 -> 0`.
   - All **9** `.got` slots (`0x64e0918 -> 0x64f06c0`, `0x64e0f30 -> 0x1778c60`, `0x64e23e0..0x64e2418` -> 7 CGU functions) verified via `.rela.dyn`.

## Negative & Corruption Controls (6 / 6 Rejected)

`audit.py --self-test` verifies committed `records.json` against live derivation and confirms 6 single-byte/bit mutations are rejected:
1. `.rodata` `0x4671d0` scheduled-factor table bit-flip
2. `.data.rel.ro` `0x6410ce8` `AwsName` slice length bit-flip
3. `.data` `0x64f06c0+0x50` `STATIC_CONFIG` `Once` state bit-flip
4. `.rodata` `0x4820f4` `Chain::fmt` PIC jump-table entry corruption
5. `.gcc_except_table` `0x19e9dc` LSDA landing-pad corruption
6. `.text` `0x1773069` CGU inter-FDE `0xCC` padding corruption

## Verification

```sh
(cd research/work-items/RE-015-i3909-data-init-unwind-closure && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-015-i3909-data-init-unwind-closure/audit.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_constants_i3909_data_init_unwind_closure_115
```
