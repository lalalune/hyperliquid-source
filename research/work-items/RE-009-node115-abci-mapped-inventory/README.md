# RE-009: Node #115 Unified `abci` Mapped Inventory (`.eh_frame` FDEs, Data/Vtable, Call Graph)

- **Component**: `abci` (GitHub Issue #3923)
- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Method**: Static ELF `.eh_frame`, `.rela.dyn`, `.rodata`, `.data.rel.ro`, `.data`, `.bss`, `.got`, and `E8` call-graph verification directly against node #115. No target execution.

## Summary (Closing Dec 11 `review.json` `mapped` Objections)

This packet unifies all binary-backed `abci` inventories for node #115 beyond panic-`Location`-only discovery into a single deduplicated, `.eh_frame`-verified inventory of **2,485 distinct FDEs (1,205,562 B)**:

1. **`RE-009-node115-abci-closure` (41 FDEs, 57 `Location` structs across 4/4 `l1/src/abci/*.rs` files)**:
   - Every `Location` struct in `.data.rel.ro` (`abci_hash.rs`, `engine.rs`, `hash_signature_tracker.rs`, `state.rs`) is verified directly via `.rela.dyn` `R_X86_64_RELATIVE` entries against `.rodata` strings, lines, and columns.
2. **`RE-009-node115-abci-crate-map` & `RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle`**:
   - All 24 crate-map ABCI FDEs, 4 lifecycle ABCI/block-apply FDEs (`0x15a20a0` `abci_state_load_hardfork_guard`, `0x5a04e40` `abci_engine_apply_block`, `0x54897e0` `exchange_end_block`, `0x4de4a60` `abci_digest_quorum_update`), 32 instruction anchors, 13 `.rodata` diagnostic literals, and 2 `.rodata` `f64` constants (`1e9`, `+Inf`).
3. **All 1,977 registered `node115` `abci` byte-windows (0 missing)**:
   - Reconciles every live registered `abci` window across `research/byte-windows/fp-abci.json` and inline entries (`706,718 B` of serializers, writers, `abci_state`/checkpoint/engine/tracker/hash-tree/rmp/Debug logic) against `.eh_frame` extents.
4. **Non-panicking `src/`-cited ABCI FDEs (137 total, 116 outside panic-`Location` closure)**:
   - Includes all 15 named non-panicking `abci_state`/block-apply/writer/restore/LtHash/step-observer/EVM-maintenance FDEs (`0x15a20a0`, `0x54897e0`, `0x4de4a60`, `0x2cc1120`, `0x32caf70`, `0x3266520`, `0x1568de0`, `0x3bec320`, `0x36c5b50`, `0x36c6100`, `0x3c27a20`, `0x3c27ba0`, `0x14c3370`, `0x1547530`, `0x38c56f0`) across all 8 `abci` `implementation_paths`.
5. **Strictly `abci`-bracketed residual `.eh_frame` FDEs (415 FDEs, 267,089 B)**:
   - Captures uncompared `.eh_frame` FDEs strictly bounded between consecutive `abci`-owned FDEs with no intervening other-component owner.
6. **Data, Vtable, Global & Static Call-Graph Census**:
   - Named globals verified against ELF sections: `abci_root_selector_bss` (`0x6500098`, `.bss`) and `abci_ecdsa_recovery_got_slot` (`0x64e0ad8`, `.got`).
   - RIP-relative reference scan across all 2,485 FDEs enumerates distinct targets in `.rodata` (`1,197`), `.data.rel.ro` (`1,726`, of which `957` carry `.rela.dyn` pointer/vtable/Location entries), `.data` (`13`), `.bss` (`1`), and `.got` (`43`).
   - Static `E8` call-graph classification: `1,757` internal edges, outbound edges categorized across 17 sibling registered components (explicitly documenting cross-component boundaries such as `0x5483850` `exchange_begin_block` in `l1-shared` and `0x160bee0`/`0x5cadd50` in `foundation`), and `682` distinct uncompared outbound callees.
   - `total_function_windows` for `identity` remains honestly `null` pending uncompared outbound callee attribution.

## Verification & Negative Controls

`verify.py --self-test` validates every FDE extent, all 57 `.data.rel.ro` `Location` structs, all 13 `.rodata` literals, both `.rodata` `f64` constants, all 32 instruction anchors, named global slots, and rejects **6/6 negative corruption controls** (tampered FDE end, dropped registered window, tampered `.rodata` constant, dropped named non-panicking ABCI FDE `0x15a20a0`, mismatched `inventory.tsv` SHA-256, and tampered `.data.rel.ro` `Location` line).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-abci-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_abci_mapped_inventory_115 -v
(cd research/work-items/RE-009-node115-abci-mapped-inventory && sha256sum -c MANIFEST.sha256)
```
