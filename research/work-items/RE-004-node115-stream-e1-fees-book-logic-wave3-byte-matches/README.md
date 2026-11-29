# RE-004 Node #115 Stream E1 Pure Business-Logic Compiled-Byte Matches (Wave 3)

- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin`)
- **Harness**: Single offline locked Cargo workspace (`harness/`, `#![forbid(unsafe_code)]`, `0` compiler warnings, permissive MIT/Apache-2.0 SPDX in `licenses.json`)
- **Verification**: Strict ELF `SHT_RELA` (`{offset, width: 4, kind, addend}`) comparison via `tools/byte_progress.py::compare` (`0` non-relocation diffs, `0` relaxations), exact `node-115-fde.tsv` bounds, direct `.rodata` / `.rela.dyn` `Location` provenance anchors, and exhaustive zero-overlap checks against `research/byte-windows.json` and all sibling compiled-byte/census packets.
- **Wave-9 consolidation prefix**: `node115-e1-w3-*` (no edits to `research/byte-windows.json`, `research/progress.json`, or generated files).

## Verified Windows (9 FDEs, 2,064 B)

| Component | Symbol | Target VA Range | Size (B) | Anchor |
|---|---|---|---:|---|
| `assets` | `SpotMeta::token_usdc_spot` | `0x3c49df0..0x3c49e6a` | 122 | `l1/src/spot_meta.rs:119:33` |
| `assets` | `SpotMeta::set_quote_tokens` | `0x3c4a190..0x3c4a25b` | 203 | `l1/src/spot_meta.rs` CGU (`0x3c49df0..0x3c4a25b`) + `cmp rcx, 0xa` |
| `assets` | `SpotMeta::token_ledger_entry` | `0x3c43300..0x3c43434` | 308 | `l1/src/spot_meta.rs:119:33` + inline `"USDC"` |
| `assets` | `SpotMeta::register_evm_contract` (copy 1) | `0x2c54260..0x2c54395` | 309 | `.rodata` `"Address is already used as EVM contract"` |
| `assets` | `SpotMeta::register_evm_contract` (copy 2) | `0x55c5f40..0x55c6075` | 309 | `.rodata` `"Address is already used as EVM contract"` |
| `assets` | `SpotMeta::register_evm_contract` (copy 3) | `0x55c6080..0x55c61b5` | 309 | `.rodata` `"Address is already used as EVM contract"` |
| `orderbook` | `GroupingSerde::deserialize` (copy 1) | `0x241c160..0x241c208` | 168 | `.rodata` `"GroupingSerde"` + `0x5f5e101` (`100_000_000` block cap) |
| `orderbook` | `GroupingSerde::deserialize` (copy 2) | `0x42211b0..0x4221258` | 168 | `.rodata` `"GroupingSerde"` + `0x5f5e101` (`100_000_000` block cap) |
| `orderbook` | `GroupingSerde::deserialize` (copy 3) | `0x50d88f0..0x50d8998` | 168 | `.rodata` `"GroupingSerde"` + `0x5f5e101` (`100_000_000` block cap) |

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_stream_e1_fees_book_logic_wave3_byte_matches_115 -v
```
