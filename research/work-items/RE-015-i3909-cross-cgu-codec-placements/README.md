# RE-015: Node #115 Cross-CGU `constants` Codec Independent Relocation Placements

- **Task / Issue**: `RE-015` / GitHub #3909 (`constants` component acceptance)
- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.230"`, `serde_json = "=1.0.140"`, `rmp-serde = "=1.3.0"` (`#![forbid(unsafe_code)]`, strictly `--offline --locked`)

## Summary

Independently reproduces and links all **29** cross-CGU first-party `constants` codec windows (`18,810 B`) in `hl-node` #115 outside the `global_constants` CGU (`0x1772f80..0x1778ad7`), placing **153 / 153** four-byte relocations (`100.00%`) using non-circular ELF/data/outside-witness rules computed **before** checking target window displacements:

- **Windows upgraded**: **29 / 29** -> **100.00% raw-equal (`relocations: null`)**
- **Raw-equal bytes**: `18,229 -> 18,810 / 18,810 B` (`+581` raw-equal bytes, `0` residual relocations)
- **Codec families covered**:
  - `ChainName` (`[Local, Sandbox, Testnet, Mainnet]`): 4 RMP `visit_str` (`150 B` × 4), 4 JSON `visit_str` (`172 B` × 4), 4 RMP `visit_bytes` (`405 B` × 4), 2 JSON `visit_bytes` (`391 B` × 2), 4 JSON `Serialize` (`386 B` × 4), 3 RMP `Serialize` (`689 B` × 3), 2 `Visitor::expecting` (`25 B` × 2)
  - `SpotMarkKind` (`[Spot, Mark, ExternalPerp]`): 3 RMP `visit_str` (`110 B` × 3)
  - `AwsName` (79 variants `Ec..EbHlPerp`): 1 RMP `visit_str` (`2,556 B`), 1 JSON `visit_str` (`2,785 B`), 1 RMP `visit_bytes` (`5,788 B`)

## Clean-Room Build Provenance

The harness (`harness/Cargo.toml`, `harness/Cargo.lock`) builds two `#![forbid(unsafe_code)]` binaries under the exact same locked dependency graph:
1. `constants_cross_cgu_codecs` (`harness/src/main.rs`, default ThinLTO CGUs): reproduces **26 / 29** windows (all 22 deserializers + all 4 `386 B` `serde_json` `Chain::serialize` FDEs via `CollectStrTrigger` keeping `format_escaped_str_contents` out-of-line).
2. `chain_ser` (`harness/src/bin/chain_ser.rs`, `-C codegen-units=1` ThinLTO + `Vec<u64>::reserve` widening): reproduces the **3 / 3** `689 B` `rmp_serde` `Chain::serialize` FDEs (`0x2674b80`, `0x467f2d0`, `0x57c1de0`), where `rmp::marker::Marker::to_u8` is constant-folded to `0xa5`/`0xa7` while `RawVecInner::do_reserve_and_handle` keeps its `align`/`elem_size` arguments intact.

## Non-Circular Placement Rules (153 / 153 Placed)

All 153 placements are resolved without peeking at target displacements in any of the 29 measured windows:

| Basis | Count | Derivation |
|---|---:|---|
| `outside_fde_witness` | 64 | Nearest Capstone-verified outside-FDE caller (strictly excluding all 29 measured windows) within 2 MiB calling the matched helper family (`rmp_unk_var`, `json_unk_var`, `rawvec_142`, `fmt_esc_552`) |
| `jump_table` | 19 | Exact unique 4-byte PIC jump table in `.rodata` matching compiled `(caller_va + add_i) - (table_va + 4*i)` |
| `rodata_chain_block_nearest_jt` | 16 | Contiguous `"LocalSandboxTestnetMainnet"` `.rodata` block nearest the function's verified jump table |
| `relro_chain_table_monotonic` | 14 | 4 unique `[Local, Sandbox, Testnet, Mainnet]` `.data.rel.ro` slice tables (`0x63f8748`, `0x6437328`, `0x64915a8`, `0x64b0908`) paired monotonically 1-to-1 with the 4 CGU clusters |
| `pinned_external_slot` | 14 | `_rjem_sdallocx` GOT slot from pinned `RE-002-node115-thinlto-external-slots-link` |
| `pinned_std_census_got` | 7 | `alloc::string::String::from_utf8_lossy` unique GOT slot from pinned `RE-002-node115-thinlto-std-vendor-census` |
| `plt_dynsym` | 7 | `_Unwind_Resume@plt` from ELF `.rela.plt`/`.dynsym` |
| `nearest_helper_fde` | 4 | Nearest `rmp_unk_var` helper FDE (`0x14a1970`) for the crate #1 cluster whose only `rmp_unk_var` callers are the 4 measured `constants` codecs |
| `relro_aws_table_by_rodata_anchor` | 3 | 2 unique 79-entry `AwsName` `.data.rel.ro` tables (`0x63f8788`, `0x6410ce8`) selected by proximity of `"Ec"` to the function's verified jump table |
| `relro_spot_mark_table_monotonic` | 3 | 3 unique `[Spot, Mark, ExternalPerp]` `.data.rel.ro` tables (`0x642d150`, `0x6479be0`, `0x64a7c68`) paired monotonically 1-to-1 with the 3 callers |
| `rodata_literal_unique` | 2 | Globally unique `"enum Chain"` literal in `.rodata` |

## Negative & Corruption Controls

- **Reversibility**: `29 / 29` windows zeroing all placed 4-byte fields reproduce the exact raw compiled `.o` SHA-256.
- **`+8`-byte displacement shifts**: `153 / 153` shifted placements rejected against node #115.
- **Alternate helper swaps**: `1,583 / 1,583` alternate helper FDE substitutions rejected.
- **Table & string-block swaps**: `131 / 131` alternate `.data.rel.ro` table / `.rodata` block substitutions rejected.
- **1-bit opcode corruption**: `29 / 29` single-bit flips rejected.

## Verification

```sh
(cd research/work-items/RE-015-i3909-cross-cgu-codec-placements && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-015-i3909-cross-cgu-codec-placements/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_constants_i3909_cross_cgu_codec_placements_115
```
