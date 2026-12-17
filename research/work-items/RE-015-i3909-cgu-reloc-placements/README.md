# RE-015 · Node #115 `global_constants` CGU & `Chain::fmt` Relocation Placements

- **Component / Issue**: `constants` (`global_constants/*`), Refs #3909
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `tikv-jemallocator = 0.6.0`, `serde = 1.0.230`, `serde_json = 1.0.154 (raw_value, unbounded_depth)` (offline, locked, zero byte transplantation, static ELF comparison only — captured binaries are never executed).

## Scope & Results

This packet independently resolves and places **366 of 378** four-byte relocation fields across all **28** still-masked windows of the `global_constants` CGU (`0x1772f80..0x1778ad7`) plus adjacent `Chain::fmt` (`0x1778c60..0x1778cca`), while leaving the **11** already-raw-equal dependency windows untouched (`RE-002-node115-constants-json-numbers-link`, `RE-002-node115-constants-json-errors-link`, `RE-002-node115-rmp-cleanup-link`) and preserving all existing `dependency` attributions:

| Metric | Before | After |
| --- | ---: | ---: |
| Processed windows (`22` first-party + `6` dependency) | 28 (+11 already raw-equal skipped) | 28 (+11 already raw-equal preserved) |
| Total `.text` bytes processed | 18,345 B | 18,345 B |
| Raw-equal bytes (processed windows) | 16,888 / 18,345 (92.06%) | **18,297 / 18,345 (99.74%)** |
| Newly raw-equal windows (zero masks) | 0 / 28 | **26 / 28 (`21` first-party + `5` dependency)** |
| Placed relocations | 0 | **366 / 378 (96.83%)** |
| Residual masked relocations | 378 | **12** (all `z_vendor/serde_json` `Location`s) |

Combined with the 11 already-raw-equal dependency windows on `main`, **37 of 39** matched `global_constants` CGU + `Chain::fmt` windows are now **100.00% raw-equal (`relocations: null`)**, including **11 of 12** first-party `global_constants` functions (`aws_name_path` `0x1772fa0`, `read_aws_name_fallback` `0x1773fd0`, `AwsName::__FieldVisitor::visit_str` `0x1774100`, `VariantNotFound::fmt` `0x1774e40`, `AwsName::fmt` `0x1774e60` with 159/159 relocs, `AwsName::from_str` `0x1775500`, `cham_dir` `0x17780c0`, `cham_dir` panic `0x1778270`, `home_dir` `0x17782e0`, `read_aws_name` `0x17783e0`, `StaticConfig::new` `0x17785f0`) plus `Chain::fmt` (`0x1778c60`) and all 10 auxiliary CGU thunks/visitors/trimmers.

## Independent Placement Methodology (Zero Peeking at Measured Callers)

[rebuild.py](rebuild.py) constructs the complete placement plan strictly from the compiled object files, ELF metadata (`.rela.dyn`, `.rela.plt`, `.dynsym`, `.rodata`, `.data.rel.ro`), and outside `.text` FDEs **before** comparing against target displacements:

| Basis | Placed | Derivation |
| --- | ---: | --- |
| `pinned_external_slot` | 157 | Pinned `RE-002-node115-thinlto-external-slots-link/bindings.json` (`_rjem_malloc`, `_rjem_sdallocx`, `panic_const_{add,sub,mul}_overflow`) verified against `.rela.dyn` `.got` |
| `aws_name_table_str` | 79 | Exact `.rodata` string pointers from the CGU's 79-entry `AwsName` `(&str)` array (`0x6410ce8`), verified against `AwsName::ALL` |
| `cgu_func` | 36 | Direct intra-CGU calls/LEAs to full-body-matched CGU FDEs |
| `cgu_residual_pair_body` | 16 | The sole 2 unmatched FDEs inside `[0x1772f80, 0x1778ad7)` (`0x1775ee0` `peek_error`, `0x1776c20` `error`), distinguished solely from their own bodies (`cmp rdx, -1; inc rdx; cmovae` vs direct load) |
| `plt_dynsym` | 15 | `_Unwind_Resume@plt` (`0x63f0a50`) directly from `.dynsym` + `.rela.plt` |
| `ext_func_got` | 10 | Full-body match of external `std`/`core`/`alloc`/`serde_core` `.o` function outside the 39 measured windows + unique `.rela.dyn` `.got` slot (including `std::env::home_dir` `0x5c9abb0 -> 0x64e2410`) |
| `rodata_cgu_block` | 10 | Exact `.o` string unique inside the jump-table-anchored CGU (`.rodata` `0x481928..0x4820f4`) or `Chain::fmt` (`0x4820f4..0x482154`) span |
| `cgu_export_got` | 9 | Unique `.rela.dyn` `.got` slot pointing to a matched `global_constants` CGU export (`0x64e23e0..0x64e2418`) |
| `rodata_literal_unique` | 9 | Exact compiler `.o` `.rodata` payload with a single unique occurrence in `.rodata` |
| `jump_table` | 7 | Exact relative PC32 cell reconstruction for all 7 jump tables (`0x481928`, `0x481ba0`, `0x481bd0`, `0x481d0c`, `0x481fc4`, `0x482048`, `0x4820f4`), each unique in `.rodata` |
| `relro_location_exact` | 4 | Exact 24-byte first-party `Location` records (`aws_name.rs:295:{44,68}`, `static_config.rs:{24:9,61:17}`), zero path rewrite |
| `relro_vtable_exact` | 3 | Exact 32-byte `(drop_ptr, size, align, method_ptr)` match via `.rela.dyn` (`0x6411278`, `0x6411298`, `0x6411400`) |
| `relro_location_cgu_block` | 2 | Exact rustc 1.95.0 `std/src/sync/once.rs:219:49` `Location` (`0x6411260`) unique inside `[0x64111d8, 0x6411450)` |
| `pinned_std_census_got` | 2 | `std::fs::read_to_string::inner` (`0x5ca4940 -> 0x64e09c0`) from pinned `RE-002-node115-thinlto-std-vendor-census` |
| `ext_func_nearest` | 2 | Nearest full-body match (`RawVecInner::do_reserve_and_handle` `0x1778b60`, `serde_json::Error::custom` `0x1778bd0`) |
| `pinned_serde_json_crate_got` | 1 | `StrRead::parse_str` (`0x64e08f8`) inside the `z_vendor/serde_json` crate span `[0x5c50d80, 0x5c57dd0)` |
| `rodata_cst4_pool` / `rodata_cst8_pool` | 2 | Aligned unique match inside the `.rodata.cst4` / `.rodata.cst8` merge pools (`"unit"` `0x459e48`, `"aws_name"` `0x458fb8`) |
| `got_dynsym` / `relro_aws_table` | 2 | `memcpy` (`0x64df508`) via `.dynsym` + `0x6410ce8` (nearest 79-entry `AwsName` table to `0x64111d8`) |

## Honest Limits & Residual Gaps

- **12 residual relocations across 2 functions** (`0x1773070` `AwsName::deserialize`: 3; `0x17771b0` `StaticConfig` `visit_map`: 9): every single one is a `z_vendor/serde_json/src/{de,read}.rs` `Location` record whose path (`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/...`) differs from crates.io `serde_json-1.0.154`. No vendor path rewriting or line renumbering is performed; all 12 stay honestly masked.
- **2 residual CGU FDEs (`0x1775ee0`, `0x1776c20`, 173 B)**: third-party `serde_json` monomorphizations (`peek_error`, `error`) remain unmatched.
- **No gate flip or new coverage extent claimed**: this packet upgrades existing registered CGU + `Chain::fmt` windows only (preserving all `dependency` tags and `prior_candidate` records).

## Negative & Corruption Controls

- **Reversibility**: zeroing every placed 4-byte field in `linked-code.bin` reproduces the exact raw compiled `.o` SHA-256 for all `28/28` windows.
- **`+8` displacement shift**: shifting every individual placed displacement by `+8` fails `compare()` (`366/366` fail).
- **`peek_error` <-> `error` swap**: swapping `0x1775ee0` and `0x1776c20` fails all `16/16` call sites.
- **`AwsName` table swap**: substituting `0x63f8788` for `0x6410ce8` fails all `65/65` affected `AwsName` string/table references.
- **1-bit corruption**: flipping 1 bit in a non-relocation byte fails all `28/28` windows.

## Offline Reproduction

```sh
p=research/work-items/RE-015-i3909-cgu-reloc-placements
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_constants_i3909_cgu_reloc_placements_115 -v
```
