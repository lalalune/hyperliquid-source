# RE-001-i3928-core-logic-wave2 — Node #115 Staking & Jailing Core Collection Byte Matches (Wave 2)

- **Issue**: #3928 (`Node #115 acceptance: Staking and validator lifecycle (staking)`)
- **Component**: `staking`
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, `--locked`, ThinLTO + `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, zero byte transplantation)
- **Gates**: `staking.identity` remains `false` (Wave 2 reduces `staking` uncompared first-party disjoint FDEs from 28 to 24 by matching +4 previously uncompared `.eh_frame` `.text` FDEs / +773 B; full component closure remains in progress).

## Summary of Matched Uncompared First-Party `.text` FDEs

| # | Function | Target VA Range | Size (B) | Raw-Equal B | Reloc B | Non-Reloc Diffs | Relocation-Qualified | Caller Context |
|---|---|---|---:|---:|---:|---:|---|---|
| 1 | `btree_unit_jailing_search_tree` | `0x35bd510..0x35bd563` | 83 | 83 (100.00%) | 0 (0 rels) | 0 | `true` (`raw_equal`) | `0x3d6e9d0` (`c_staking/jailing.rs`) |
| 2 | `drop_l1map_into_iter_time` | `0x3d8ce70..0x3d8ceca` | 90 | 82 (91.11%) | 8 (2 rels) | 0 | `true` | `0x3d6f520` (`c_staking/jailing.rs`) |
| 3 | `drop_l1map_unit_jailing` | `0x36d5620..0x36d568c` | 108 | 90 (83.33%) | 20 (5 rels) | 0 | `true` | `0x3676a30` (`c_staking/jailing.rs`) |
| 4 | `vd_bsearch_32_u64` | `0x455abb0..0x455ad9c` | 492 | 472 (95.93%) | 20 (5 rels) | 0 | `true` | `0x4351520` (`l1/src/staking.rs`) |
| **Total** | **4 previously uncompared FDEs** | — | **773** | **727 (94.05%)** | **48 (12 rels)** | **0** | **4/4 (`true`)** | Disjoint from `byte-windows.json` & Wave 1 |

## Binary-Backed Observations & Established Semantics

1. **`btree_unit_jailing_search_tree` (`0x35bd510..0x35bd563`, `83 B`, 100.00% raw-equal)**:
   - `alloc::collections::btree::search::NodeRef::search_tree` instantiated for `BTreeMap<(), JailingInfo>` where `JailingInfo = { map: L1Map<[u8; 20], Time>, set: L1Set<Time> }` (`sizeof(JailingInfo) = 64 B`, leaf node `len` at `+0x2ca`, `edges` at `+0x2d0`).
   - Zero relocations; compiled bytes match node #115 byte-for-byte (`83/83 B`).
2. **`drop_l1map_into_iter_time` (`0x3d8ce70..0x3d8ceca`, `90 B`)**:
   - `core::ptr::drop_in_place<L1MapIntoIter<[u8; 20], Time>>` (`sizeof(([u8; 20], Time)) = 32 B`, `shl rsi, 5` -> `_rjem_sdallocx` on `Small` `VecDeque`, or `dying_next` loop on `Large` `BTreeMap`).
3. **`drop_l1map_unit_jailing` (`0x36d5620..0x36d568c`, `108 B`)**:
   - `core::ptr::drop_in_place<L1Map<(), JailingInfo>>` (niche-tagged `0x8000_0000_0000_0000` discriminating `Large(BTreeMap)` vs `Small(VecDeque)` with `shl rbx, 6` = 64 B element deallocation via `_rjem_sdallocx` and unwind landing pad).
4. **`vd_bsearch_32_u64` (`0x455abb0..0x455ad9c`, `492 B`)**:
   - `alloc::collections::vec_deque::VecDeque<([u8; 32], u64)>::binary_search_by` (`40 B` element stride `5 * 8`, `32 B` `memcmp` key lookup used by `l1/src/staking.rs` stake lookup `0x4351520`).

## Verification & Negative Controls

Run offline from repository root:
```bash
python3 -O research/work-items/RE-001-i3928-core-logic-wave2/verify.py --self-test --rebuild
python3 -O -m unittest -v tests/test_staking_i3928_core_logic_wave2_115.py
(cd research/work-items/RE-001-i3928-core-logic-wave2 && sha256sum -c MANIFEST.sha256)
```

All 6 negative/corruption controls are verified to reject (`non_reloc_1byte_flip`, `target_va_shift_plus1`, `target_va_shift_minus1`, `dropped_relocation_entry` on `vd_bsearch_32_u64`, `out_of_bounds_relocation`, and `drop_l1map_dropped_reloc`).

## Remaining Gaps

- 1 of 4 windows (`0x35bd510`, 83 B) is 100.00% raw-equal with 0 relocations; the other 3 windows have 12 relocation sites (48 masked bytes) pending concrete target-symbol placement closure.
- 24 first-party `staking` FDEs from the 445-FDE denominator remain uncompared for subsequent waves.
