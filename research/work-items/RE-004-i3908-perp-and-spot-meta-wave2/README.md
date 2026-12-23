# RE-004 · Node #115 `assets` `PerpMeta` and `SpotMeta` business-logic wave 2

Issue #3908 (`Node #115 acceptance: Assets and fixed-point quantities (assets)`).
Target: Linux x86-64 `hl-node` #115, `105,896,032` bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can five previously unmatched first-party `assets` business-logic FDEs —
including `PerpMeta::margin_table` (`0x3c43150`, one of the last two unmatched
`key_business_fdes` in `RE-004-node115-assets-closure`, advancing
`key_business_fdes` from `10/12` to `11/12`), `PerpMeta::default_leverage`
(`0x420adb0`), and three `SpotMeta` `wei_per_sz` fixed-point scaling functions
(`0x46aa2e0`, `0x3f10820`, `0x434f580`) — be independently reconstructed from
zero-dependency `#![forbid(unsafe_code)]` Rust under `rustc 1.95.0` with
zero non-relocation byte differences and 1-to-1 uniqueness across all `135,313`
`.eh_frame` FDEs?

| Window ID | `.text` FDE range | Bytes | Raw-equal | Relocs (`4 B` ea) | Non-reloc equal | Semantic identity & `Location` anchor |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-i3908-b3-assets-perp-margin-table-3c43150` | `0x3c43150..0x3c432f4` | 420 | 380 | 10 | 380 / 380 | `PerpMeta::margin_table` (`key_business_fde`, `l1/src/perp_meta.rs:247:72`, `LazyLock<[MarginTierMapStub; 256]>` fast path for `id < 50`, `Map<u32, MarginTable64>` lookup for `id >= 50`) |
| `node115-i3908-b3-assets-perp-default-leverage-420adb0` | `0x420adb0..0x420af49` | 409 | 397 | 3 | 397 / 397 | `PerpMeta::default_leverage` (`l1/src/perp_meta.rs:163:38`, `asset_info` + `margin_table` + `Map::first_value` clamped to `20`, default `3`, `MarginMode` -> `Cross`/`Isolated`) |
| `node115-i3908-b3-assets-spot-mul-wei-per-sz-div-min1-46aa2e0` | `0x46aa2e0..0x46aa463` | 387 | 347 | 10 | 347 / 347 | `SpotMeta::mul_wei_per_sz_div_min1` (`l1/src/spot_meta.rs:119:33` & `1206:57`, overflow-safe `a * wei_per_sz / denom` with `LazyLock<()>` once-guard and `NonZeroU64::MIN` floor) |
| `node115-i3908-b3-assets-spot-mul-wei-per-sz-div-ceil-3f10820` | `0x3f10820..0x3f1093e` | 286 | 266 | 5 | 266 / 266 | `SpotMeta::mul_wei_per_sz_div_ceil` (`l1/src/spot_meta.rs:119:33` & `1206:57`, `u128` `(x * scale).div_ceil(denom)` -> `Option<NonZeroU64>`) |
| `node115-i3908-b3-assets-spot-wei-to-sz-434f580` | `0x434f580..0x434f65c` | 220 | 205 | 4 | 205 / 205 | `SpotMeta::wei_to_sz` (`l1/src/spot_meta.rs:119:33` & `1206:57`, `wei / wei_per_sz(token)`) |
| **Total** | **5 complete `.eh_frame` FDEs** | **1,722** | **1,595** | **32 (128 B)** | **1,594 / 1,594 (100.00%)** | **0 non-relocation diffs, 0 overlaps, 0 false positives across 135,313 FDEs** |

## Method, controls, and limits

1. **Clean-room compilation**: [assets_wave2.rs](assets_wave2.rs) is
   `#![forbid(unsafe_code)]`, has zero external crate dependencies, and is
   compiled twice from scratch into temporary directories with
   `rustc +1.95.0 --edition=2021 --crate-type=lib -C codegen-units=1 -C opt-level=3 -C overflow-checks=yes`
   to verify deterministic byte-for-byte codegen. Zero target bytes are copied.
2. **1-to-1 whole-binary uniqueness**: Each compiled FDE body is scanned
   against every `.eh_frame` FDE of the same length across all `135,313` FDEs
   of `hl-node` #115; every function uniquely matches its single target VA (`1`
   hit each, `0` false positives).
3. **Negative & corruption controls**:
   - **1-bit non-relocation flip**: flipping 1 bit in a non-relocation byte
     fails `tools/byte_progress.compare` for all `5 / 5` FDEs.
   - **+1-byte target shift**: shifting the target `.text` slice by `+1` byte
     fails for all `5 / 5` FDEs.
   - **Omitted relocation**: dropping a relocation record from the mask fails
     for all `5 / 5` FDEs.
4. **Remaining gaps (honest limits)**:
   - All `32` relocation slots (`128` B) in these 5 new FDEs remain masked
     (to be resolved in a subsequent zero-peeking relocation pass).
   - `WireQty::decimal96_normalize` (`0x41c57f0`, `915` B, the single remaining
     unmatched `key_business_fde`), `PerpMeta`/`SpotMeta` `px_divisor` &
     `wire_to_px`, `tikv-jemallocator`-using `assets` functions (`coin_to_perp`,
     `token_name`, `pdi` allocators), and remaining `assets` FDEs remain open.
     The `assets` `identity` gate remains `false`. No captured binary was
     executed.


- **Registry overlap note (`0x3c43150`):** `0x3c43150..0x3c432f4` (`420` B,
  `l1/src/perp_meta.rs:247:72`) is already registered in `research/byte-windows.json`
  under `node115-risk-margin-resolver-3c43150` (`component: "risk"`). This packet
  independently corroborates it from zero-dependency `assets` source and stages only
  the four overlap-free `assets` FDEs (`0x420adb0`, `0x46aa2e0`, `0x3f10820`,
  `0x434f580`, totaling `+1,302` B) in its `byte-windows.json` delta.

## Offline replay

```bash
p=research/work-items/RE-004-i3908-perp-and-spot-meta-wave2
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_assets_i3908_perp_and_spot_meta_wave2_115.py
```

Captured replay output is recorded in [offline.log](offline.log).


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/perp_meta.rs:163:38` (asset lookup unwrap) in 0x420adb0; the harness had that
unwrap in `assets_wave2.rs`. It is now `perp_meta::info` in `l1/src/perp_meta.rs` (a `[path]` module, placed on that line
and column by padding) and `census.py` passes `--remap-path-prefix PACKET/l1=l1` so rustc writes the file name as node 115
does (checked by listing the Location records of the built object). `PYTHONDONTWRITEBYTECODE=1 python3 census.py --check`
passes with bodies.bin and windows.json unchanged (offline.log), and `tools/panic_locations_115.py` reports 0 first-party
Locations without harness code for this packet.
