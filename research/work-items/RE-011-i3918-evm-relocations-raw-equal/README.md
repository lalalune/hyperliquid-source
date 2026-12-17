# RE-011-i3918-evm-relocations-raw-equal: Node #115 `evm` Independent Relocation Placements (84 First-Party FDEs -> 100% Raw-Equal)

- **Issue**: `#3918` (`evm` — HyperEVM execution, `l1/src/evm/*`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Tools**: Python 3.14, Capstone 5.0.7 (`CS_ARCH_X86`, `CS_MODE_64`), `tools/byte_progress.py`.
- **Execution boundary**: Static ELF analysis and blind relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades **84** existing first-party `evm` windows (`10,805 B`) from relocation-qualified (`0` raw-equal) to **84/84 100.00% raw-equal (`relocations: null`)**, raising `evm` raw-equal bytes by `+599 B` (`10,206 -> 10,805 B` over the upgraded subset). Zero new coverage extent, zero dependency drift, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Peeking)

Every one of the **150** placed PC32 relocation fields is independently derived directly from `.rodata` / `.data.rel.ro` invariants without reading the target window's native displacements:

| Category | Windows | Bytes | Relocs Placed | Independent Derivation Basis |
| --- | ---: | ---: | ---: | --- |
| `visitor_expecting` (`EvmBlockWire`, `ReadPrecompileResult`, `TxTypeWire`, `BlockBodyWire`, `EvmTxLookup`, `EvmUserModifyAction`, `L1ToEvmErc20Transfer`, `L1ToEvmNativeTokenTransfer`, etc.) | 75 | 1,875 B | 75 `PC32` | Strictly unique 1-hit `.rodata` singleton per label (matching `mov edx, imm32` length in unlinked compiler bytes, excluding `" with "` element-count strings; 6 multi-hit `"struct EvmState"` / `"struct HyperEvm"` windows honestly skipped) |
| `hyperevm_field_visitor` (`HyperEvm::FieldVisitor::visit_bytes` ×3 @ `0x299c930`/`0x4339e20`/`0x5472610`; `HyperEvm::FieldVisitor::visit_str` ×5 @ `0x299d070`/`0x299d2f0`/`0x433a560`/`0x433a7e0`/`0x5472d50`) | 8 | 8,689 B | 68 `PC32` | Blind 4B-aligned `.rodata` 27-cell PIC jump-table scan requiring every destination to land on a Capstone-verified instruction boundary inside the unlinked compiler body (8/8 strictly unique 1-hit tables) + strictly unique 16B-aligned `.rodata.cst16` (`< 0x458000`) singleton scan for all 12 `HyperEvm` SIMD field-name chunks |
| `scaled_precompile_selector` (`0x46a0eb0..0x46a0fa1`) | 1 | 241 B | 7 `PC32` | Blind `.data.rel.ro` scan for the contiguous 7×40-byte scaled precompile table (`0x01/5`, `0x05..=0x09/10`, `0x0a/40`) -> strictly unique 1-hit at `0x6492f30`, placing `0x6492f30 + i * 0x28` |
| **Total** | **84** | **10,805 B** | **150** | **84/84 100.00% raw-equal (`0` remaining relocations)** |

## Negative Controls & Reversibility

- **Reversibility (84/84)**: restoring every placed 4-byte field recovers the exact original unlinked compiler bytes (`prior_candidate.source.body_sha256`) byte-for-byte.
- **+8 displacement shift (150/150)**: shifting any placed destination by `+8` bytes fails raw equality.
- **+4 jump-table shift (8/8)**: shifting any jump-table base by `+4` bytes fails raw equality.
- **1-bit body flip (84/84)**: flipping byte 0 of any placed body fails raw equality.
- **Target digest authentication**: `rebuild.py` verifies `artifacts/node/115/hl-node` SHA-256 before reading any ELF section.

## Limitations

- Covers 84 of the existing first-party `evm` windows (`10,805 B`). The 6 multi-hit `"struct EvmState"` / `"struct HyperEvm"` `Visitor::expecting` windows, remaining masked `serde`/`serialize`/`debug-wave2` `.text`/`.data.rel.ro` references, and unmatched first-party `evm` FDEs remain open for subsequent batches.
- All 84 original unlinked registry entries are preserved intact in `previous.json` and inline under `prior_candidate`.

## Offline Replay & Verification

```bash
(cd research/work-items/RE-011-i3918-evm-relocations-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3918-evm-relocations-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_evm_i3918_relocations_raw_equal_115.py
```
