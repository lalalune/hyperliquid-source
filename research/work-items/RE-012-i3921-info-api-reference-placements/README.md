# RE-012: Node #115 `info-api` Reference Placements (`#3921`)

- **Issue**: `#3921` (`info-api` — Info API, `info_server/*`).
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes).
- **Coordinate system**: Linked ELF virtual addresses (`.text`, `.rodata`, `.data.rel.ro`, `.got`, `.plt`).
- **Scope**: Independently derive and verify reference placements across all **168** currently registered first-party `info-api` `.text` FDE windows (`45,593 B`, `1,375` compiler relocations), preserving every prior candidate under `prior_candidate` and keeping all ambiguous sites unplaced with their original relocation masks.

## Summary of Results

| Metric | Before | After | Delta |
| --- | ---: | ---: | ---: |
| `info-api` windows | 168 | 168 | 0 (no extent inflation) |
| Total `info-api` bytes | 45,593 | 45,593 | 0 |
| Raw-equal bytes | 40,238 (88.25%) | **44,825 (98.32%)** | **+4,587 B** |
| Remaining relocation bytes | 5,500 | 840 | -4,660 B |
| Relocation-qualified windows | 168 / 168 | 168 / 168 | 0 regressions |
| 100% raw-equal complete FDEs | 0 / 168 (0 B) | **41 / 168 (1,025 B)** | **+41 FDEs (+1,025 B)** |
| Relocations placed | 0 | **1,165** | +1,165 |
| Relocations remaining (honestly unplaced) | 1,375 | 210 | -1,165 |

## Independent Non-Circular Derivation Rules

`rebuild.py` classifies relocation sites solely from the compiled source bytes and window metadata (never by reading native displacements from `artifacts/node/115/hl-node`), derives each target VA independently from ELF sections/tables or `research/byte-windows.json`, and checks byte-exact agreement only after placement:

| Category | Placed | Independent Basis |
| --- | ---: | --- |
| `got_runtime_slot` | 563 | 8 unique `.got` slots: `memcpy@GLIBC_2.14` (`0x64df508`, `R_X86_64_GLOB_DAT`) plus 7 `R_X86_64_RELATIVE` slots pointing to already-matched FDEs (`_rjem_malloc` `0x64df480`, `handle_alloc_error` `0x64df490`, `_rjem_sdallocx` `0x64df4a0`, `panic_in_cleanup` `0x64df4c0`, `serde_json::error::Error::syntax` `0x64e0b08`, `panic_const_async_fn_resumed_panic` `0x64e1360`, `panic_const_async_fn_resumed` `0x64e1368`). |
| `unique_location_struct` | 220 | Unique `.data.rel.ro` + `.rela.dyn` `Location` records for `info_server/src/abci_state_info_handler.rs` at `:81:12` (`0x6442df8`), `:82:16` (`0x6442de0`), `:127:12` (`0x64434d0`), and `:664:120` (`0x6441ad8`). |
| `plt_runtime_stub` | 208 | `_Unwind_Resume@plt` (`0x63f0a50`) derived from `.rela.plt` `R_X86_64_JUMP_SLOT` (`_Unwind_Resume@GCC_3.0`) and `.plt` indirect jump resolution. |
| `unique_text_helper` | 60 | Unique (`n=1` by compiled body digest) matched helpers in `research/byte-windows.json`: `drop_in_place::<Pin<Box<dyn Future>>>` (`0x29e1c90`, `0x2aa8a20`), `serde::de::Error::unknown_variant` (`0x2cf1360`), and `serde_json` cleanup (`0x2ef3770`). |
| `unique_rodata_switch_table` | 50 | 4-state `async` `Future::poll` relative switch tables derived from compiled arm offsets and uniquely located (`n=1`) across all of `.rodata`. |
| `visitor_rodata_description` | 41 | Whole `"struct variant NodeInfoRequest::<Variant>"` descriptions uniquely located (`n=1` excluding `" with "`/`"2"` suffixes) in `.rodata` and cross-checked against `.data.rel.ro` `dyn Expected` vtables (`(0, 0, 1, fmt_va)`). All 41 `Visitor::expecting` FDEs (`1,025 B`) are now 100% raw-equal with `relocations: null`. |
| `contiguous_rodata_field_table` | 15 | Unique (`n=1`) contiguous `.rodata` field-name table (`0x641ce2..0x641d48`) for `PerpAssetCtxApi` (`0x2ed7ce0`) and `SpotAssetCtxApi` (`0x2ed7f30`). |
| `nearest_text_helper` | 5 | Nearest identical-body `serde_json` helpers (`0x2ed8fc0`, `0x2ed90c0`, `0x2ee9e50`); repeated serializer helpers whose nearest-body trial fails (`0x2ebfd30`, `0x2ec4170`, `0x2ec2ac0`) remain unplaced. |
| `unique_rodata_literal` | 2 | Unique (`n=1`) `.rodata` field names `"maxTradeSzs"` (`0x644263`) and `"availableToTrade"` (`0x452e70`) in `ActiveAssetData` (`0x2f13e00`). |
| `info_request_variant_table` | 1 | Unique (`n=1`) 55-entry `&str` slice array (`0x643a9e0`, `"fileSnapshot"`..`"userStarState"`) in `.data.rel.ro` for `InfoRequest::visit_str` (`0x2744200`). |

## Negative Controls & Honest Limitations

- **+8-byte target shift control**: all **1,165 / 1,165** placed relocations fail byte equality when their target VA is shifted by `+8`.
- **Single-bit mutation control**: all **168 / 168** linked windows fail `tools/byte_progress.py::compare` when 1 bit is flipped in a non-relocation byte.
- **Alternate visitor-string control**: all **40 / 40** non-selected `.rodata` occurrences of `"struct variant NodeInfoRequest::*"` (e.g. `" with N elements"` / `SubAccounts2` prefix) fail byte equality.
- **Residual unplaced sites (`210` relocations)**: includes ambiguous inner `Future` vtables in `.data.rel.ro`, per-query `with_abci_state` lock-scope helpers, duplicated `:693:1` `Location` (`0x6446310` vs `0x644c9b8`), non-unique 16-byte SIMD string chunks in `0x2744200`, and repeated `serde_json` field helpers (`0x2ebfd30`, `0x2ec4170`, `0x2ec2ac0`). These remain masked and unplaced.
- **Gate status**: this packet advances `info-api` compiled-byte raw equality; it does **not** flip the `info-api` `identity` gate (unmatched first-party `info_server/*` FDEs and residual relocations remain open under `#3921`).

## Offline Replay & Verification

No captured binary is executed. All checks run offline on the authenticated static ELF image.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3921-info-api-reference-placements/rebuild.py --verify --stage-check
(cd research/work-items/RE-012-i3921-info-api-reference-placements && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_info_api_i3921_reference_placements_115.py
```
