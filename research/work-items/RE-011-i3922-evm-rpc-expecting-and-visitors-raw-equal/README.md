# RE-011 · Node #115 `evm-rpc` `visitor_expecting` & Field-Visitor Independent Relocation Placements (9 Complete FDEs -> 100% Raw-Equal)

- **Issue**: `#3922` (`evm-rpc`, `evm_rpc/*`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: Static ELF analysis and independent relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades **9** masked first-party `evm-rpc` FDEs (**793 B**, **14 relocations**) to **9/9 100.00% raw-equal (`relocations: []`)**, lifting `evm-rpc` complete raw-equal FDEs from `2/24` to **`11/24` (45.8%)** once merged by `@integrator`. Zero coverage extent inflation, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **14** placed relocation fields across all 9 windows is derived independently without reading the target window's native displacements:

| Category | Windows | Bytes | Relocations Placed | Independent Derivation Basis |
| --- | ---: | ---: | ---: | --- |
| `visitor_expecting` (`EvmRpcConfig`, `JsonRpcError`, `JsonRpcResult::{Error,Success}`, `JsonRpcResponse`, `ParamsObject` ×2) | 7 | 175 B | 7 `PC32` | Unique 1-hit `.rodata` singleton `struct EvmRpcConfig` (1); unique 1-hit contiguous 5-label `.rodata` block for `JsonRpcError..ParamsObject` (5); exact 2-hit non-`" with "` scan for `struct ParamsObject` CGU-1 copy (1) |
| `AccountOverride::FieldVisitor::visit_str` (`0x2745310`) | 1 | 354 B | 6 (`5 PC32` + `1 PLT32`) | Blind 20-cell `.rodata` instruction-boundary jump-table scan (`cmp rcx, 0x13`) (1); 3 unique 16-byte-aligned `.rodata.cst16` SIMD singletons (`compileToAddress`, `MovePrecompileTo`, `movePrecompileTo`) (3); unique `.rela.dyn` `.data.rel.ro` 7-field `FIELDS` slice table in CGU 0 (1); CGU-0 `serde_json::Error::unknown_field` from non-`evm-rpc` witness `node115-fp-w3-field-send-asset-cross-chain-json-23c9bd0` (1) |
| `EthCallOverrides::FieldVisitor::visit_str` (`0x29aee50`) | 1 | 264 B | 1 `PC32` | Blind 9-cell `.rodata` instruction-boundary jump-table scan (`cmp rdx, 8`) (1) |
| **Total** | **9** | **793 B** | **14** | **9/9 100.00% raw-equal (`0` remaining relocations)** |

## Negative Controls & Cross-Host Determinism

- **Reversibility (9/9)**: restoring every placed 4-byte field recovers exact unlinked compiler bytes (`previous.json` `source.body_sha256`).
- **+8 displacement shift (14/14)**: shifting any placed destination by `+8` fails raw equality.
- **+4 jump-table shift (2/2)**: shifting either jump-table placement by `+4` fails raw equality.
- **1-bit body flip (9/9)**: flipping byte 0 of any placed body fails raw equality.
- **Cross-host & `-O` safety**: `rebuild.py` embeds no runtime Python/library version strings in `comparison.json` and raises `RuntimeError` for every invariant check.

## Limitations

- Covers 9 complete first-party `evm-rpc` FDEs (`793 B`). The remaining 13 masked `evm-rpc` windows (9 async poll state machines, 2 `ExpensiveCallLimiter` methods, `ExpensiveCallLimiterConfig::serialize`, `resolve_block_number`) remain open for subsequent batches.
- Shared registry `research/byte-windows.json` is intentionally not edited here; all original entries are preserved in `previous.json`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_evm_rpc_i3922_expecting_and_visitors_raw_equal_115.py
```
