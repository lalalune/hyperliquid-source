# RE-006 · Node #115 `orderbook` Core Drops and Spot User Order Lookup (Issue #3915, Batch 1)

## Target & Scope

- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component**: `orderbook` (`l1/book/*`, `l1/slab/*`, `l1/books.rs`, `l1/order_wire.rs`; GitHub issue #3915, work queue `RE-006`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps`), `#![forbid(unsafe_code)]`, 100% offline.
  - `stubs.rs` + `spot_lookup.rs`: pure `std`, zero external crate dependencies.
  - `jem_drops/`: pinned offline `tikv-jemallocator = "=0.6.0"` matching node #115's jemalloc `sdallocx` deallocation calls.
- **Gate honesty**: `identity` remains `false`. This packet adds **64 strictly disjoint first-party `orderbook` `.text` FDEs (`+7,489 B`)**, all `100.00%` relocation-qualified (`0` non-relocation byte diffs, `0` overlaps with existing `research/byte-windows.json` entries).

## Matched FDE Families (Observed)

| Family | Count | Bytes / FDE | Total Bytes | Grounding / Binary Signature |
| --- | ---: | ---: | ---: | --- |
| `Books::spot_user_order_ntl` (`NoopAux` `0x556c5e0`, `LiveAux` `0x556c780`) | 2 | 404 B | 808 B | `l1/src/books.rs:14:16` + `indexmap/src/map.rs:762:26`; `Exchange` offsets `+0x3ae0`/`+0x4650`, 20-byte `User` SIMD compare, `0x70`-byte 16-byte-aligned `UserError` (`0x1a2` `Ok` tag) |
| `drop_in_place::<Slab<BookOrder>>` (`Vec<SlabEntry<BookOrder>>`) | 25 | 167 B | 4,175 B | `0x110`-byte `BookOrder` stride, `SlabEntry::Vacant` niche tag `2`, `OrderCore.relationships.children` (`+0x50`, `shl 3`), `OrderCore.builder.sub_builders` (`+0x78`, `neg; jo; jae; shl 5`) |
| `drop_in_place::<OrderCore>` (CGU-A) | 28 | 62 B | 1,736 B | `+0x30` (`shl 3`) + `+0x58` (`neg; jo; jae; shl 5`); includes direct `core_book_slab_fdes` callee `0x243a3b0` (6 callers) plus `0x2ca5eb0`, `0x2e02220`, `0x4dfc9c0`, `0x50f2320`, `0x51c7af0`, `0x5640790` |
| `drop_in_place::<OrderCore>` (CGU-B) | 1 | 57 B | 57 B | `0x5957f70`: direct callee of 14 core `orderbook` FDEs (`+0x30` `shl 3`, `+0x58` `test; jle; shl 5`) |
| `drop_in_place::<SlabEntry<BookOrder>>` / `Option<(BookOrder, bool)>` | 4 | 76 B | 304 B | `0x22fc6c0`, `0x3d83940`, `0x4230ff0`, `0x5b0c570` (`cmp dword [rdi], 2` + `OrderCore` drop at `+0x50`/`+0x78`) |
| `drop_in_place::<(BookOrder, BookOrder)>` (CGU-A & CGU-B) | 2 | 157 B / 122 B | 279 B | `0x2429f30` (called by `Book_assert_not_crossed_cgu_a1/a2`), `0x59474d0` (called by `Book_assert_not_crossed_cgu_b1/b2`) |
| `drop_in_place::<BookOrder>` | 2 | 65 B | 130 B | `0x2312360`, `0x4234100` (`+0x50` `shl 3`, `+0x78` `neg; jo; jae; shl 5`) |
| **Total** | **64** | — | **7,489 B** | **64/64 relocation-qualified; 0 non-relocation diffs; 0 overlaps** |

## Negative / Corruption Controls

`rebuild.py --self-test` verifies across all 64 FDEs:
1. Flipping a non-relocation byte in every compiled FDE body (`64/64`) is rejected by `byte_progress.compare`.
2. Shifting every ELF relocation offset by `+8` (or `-8` near end) is rejected.
3. Invalid relocation kind (`99`) is rejected (`64/64`).
4. Truncated body extent is rejected (`64/64`).
5. Staged merge into `research/byte-windows.json` passes `byte_progress.load_coverage` with zero overlaps and exact digest pins.

## Reproduction

```bash
export PYTHONDONTWRITEBYTECODE=1
(cd research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/rebuild.py --verify-only --staged-check --self-test
python3 -m unittest -v tests/test_orderbook_i3915_core_drops_and_lookup_115.py
```

Full live offline rebuild from Rust source:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/rebuild.py --build --staged-check --self-test
```

## Remaining Gaps & Next Step

- Relocations in these 64 windows remain masked (0 raw-equal windows in this batch); relocation placement and raw-equal promotion belong to a follow-up batch.
- Core matching/book-mutation FDEs (`BookOrders::unlink_from_level`, `Book::insert_order_priority_ring_append`, `BookOrders::slab_insert_and_link`, `Level::modify_order_sz` CGU-A, `Book::impact_walk`, `OrderPriceShape`) remain open for Batch 2+.
