# RE-006 #3915: data and vtables the named orderbook functions refer to

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for addresses, sections, relocations and reference counts. Inference for the kind
  `vtable`, which rests on word layout. No data is compared with rebuilt data, and no window or gate changes.

## Question

Which data must be reproduced along with the 1,650 functions that the
[ownership inventory](../RE-006-i3915-orderbook-ownership-inventory/README.md) names as orderbook?

## Result

The functions refer to 2,481 distinct data addresses. [data.tsv](data.tsv) has one row for each, with the number of
functions that use it. The input is the 1,631 reviewed orderbook windows and 19 core-file functions of the ownership
inventory, so this packet is regenerated (`data.py --write`) whenever that inventory is. (Regenerated 2026-12-22: the
2026-12-19 inventory refreshes had grown the input from 1,228 to 1,376 functions without a regeneration, which left
the replay red. Regenerated again in run 10 of the orderbook lead, 2026-12-22, from the refreshed inventory at
66a1c3c363 and after the jump-table owner moves of
[RE-006-i3915-orderbook-table-owners](../RE-006-i3915-orderbook-table-owners/README.md). Regenerated in run 11,
2026-12-22, from the inventory at df9ae0852a plus the seven UserData/PerpData windows moved from risk to orderbook. Regenerated in run 12, 2026-12-23, from the inventory
refreshed at a863ef7f09 after 31 more windows of the part workers. Regenerated in run 17, 2026-12-23, from the
inventory refreshed at 5f68698928. Regenerated in run 20, 2026-12-24, from the inventory refreshed at d4681ebb86.)

| Section | Kind | Addresses |
| --- | --- | ---: |
| `.rodata` | constant or text | 1,740 |
| `.data.rel.ro` | vtable | 340 |
| `.data.rel.ro` | panic `Location` | 184 |
| `.data.rel.ro` | pointer table, for example format pieces | 213 |
| `.data` | other | 4 |

The vtables point to 253 distinct methods and 38 distinct drop functions. 100 of the methods are among the 1,650 input
functions.

## Who owns the slot targets

[slots.tsv](slots.tsv) has one row per vtable slot (393 slots, 291 distinct targets) with the registry owner of its
target when the table was written (`slots.py --write`). The replay checks the slot and target columns against
`data.tsv`; the owner column is a snapshot and later registry changes are only counted on stderr.
Output: [slots.log](slots.log).

| Owner of the slot target (snapshot) | Distinct targets |
| --- | ---: |
| registered library code (foundation 147, storage 4, orderbook 3, action-wire 6) | 160 |
| registered orderbook | 100 |
| registered other first-party (assets 12, foundation 10, risk 3, action-wire 1, node-runtime 2, l1-shared 1, bridge 1, consensus 1) | 31 |
| no registered window | 0 |

All 340 vtables have every slot on a registered window. The previous inventory
reported six unresolved targets on nine tables. Reconciliation of the compiled
tables with that report failed because `slots.py` read only the shard directory.
The existing `byte_progress.load_registry` reader includes both the top-level
registry and its shards. The six targets are slot-zero Debug methods in
`rust-core` at `0x22f4740`, `0x23206f0`, `0x23209b0`, `0x2453a40`, `0x25fe560`
and `0x2e30500`. The slot list and data addresses are unchanged. The regression
checks those nine references and all 393 snapshot entries. Registration of a
method does not establish the table bytes or the method's full dependencies.

## Which data is already compared

[coverage.tsv](coverage.tsv) has one row per address of `data.tsv` with the registered data window (from
`research/data-windows/*.json`) that contains it, written by `coverage.py --write`. As with slots, the window column
is a snapshot and later registry changes are counted on stderr only. Output: [coverage.log](coverage.log).

| Section and kind | Covered by a data window | Addresses |
| --- | ---: | ---: |
| `.rodata` constant or text | 1,654 | 1,740 |
| `.data.rel.ro` vtable | 298 | 340 |
| `.data.rel.ro` pointer table | 205 | 213 |
| `.data.rel.ro` panic `Location` | 184 | 184 |
| `.data` other | 0 | 4 |

The snapshot uses the registry at `2c16f764a3` with the new `ob-rodata`
and `ob-vtable` shards. Because the older expected-vtable test used a
shared ID prefix, it also counted the new tables. It now checks all 206
original and 26 additional records by ID and address in their respective
shards. Two independent builds agree on the `Slab` table bytes and method
relocations at `0x64255d0` and `0x64265b0`. Only the earlier registration
counts for each.

## Earlier snapshots

Snapshot of 2026-12-24 (run 20, 294 tables and 1,051 constants covered). data.tsv regenerated from the run-20 ownership inventory (1,650 functions, 2,481 addresses; [offline.log](offline.log)); 149 more constants are covered, mostly by other lanes' data windows, and 3 more vtables (2 `Expected` Slab of RE-006-i3915-orderbook-expected-vtables). The 8 open pointer tables and 46 open vtables include new rows from the larger inventory. Earlier snapshot of 2026-12-24 (run 18, second): 2 more vtables (`Option<Tif>` Debug, RE-006-i3915-orderbook-expected-vtables) and 5 more constants (among them the templates and file names of [RE-006-i3915-orderbook-fmt-templates](../RE-006-i3915-orderbook-fmt-templates/README.md)) are covered; the 3 open pointer tables are the RandomState KEYS LocalKey objects of [RE-006-i3915-randomstate-localkeys](../RE-006-i3915-randomstate-localkeys/README.md), which the registry cannot hold as data windows. Earlier snapshot of 2026-12-24 (run 18; vtables 289, constants 897): coverage.py now reads research/data-windows.json and every shard it lists, not only research/data-windows/*.json, so windows in other packets' registry files (for example the assets `RE-004-node115-m-assets-b/candidates.json` Location windows and the bridge candidates) count; with the 10 Location windows of [RE-006-i3915-orderbook-foreign-locations](../RE-006-i3915-orderbook-foreign-locations/README.md) every `Location` address is covered. Earlier snapshot of 2026-12-23 (run 17, third; locations 152, pointer tables 202, vtables 281, constants 887): regenerated with data.tsv from the refreshed
inventory (2,418 addresses; covering window components as printed in [coverage.log](coverage.log)).
Earlier snapshot of 2026-12-23 (run 17, second; 2,393 addresses, vtables 285 of 336): 26 more vtables are covered, the market
`Px` / `Sz` / `&Px` Debug vtables of RE-006-i3915-orderbook-expected-vtables registered under assets (assets 11 -> 37);
two addresses moved between other lanes' windows (orderbook 958 -> 956, library code under foundation 290 -> 292). The five
open `<&str as Expected>` vtables (slot 0x5c4f180) are covered by data windows of other packets' registry files outside
`research/data-windows/` (bridge `RE-011-node115-m-bridge-b/candidates.json`, `overlaps.py`), which this snapshot does not read.
Earlier snapshot of 2026-12-23 (run 17): 9 more vtables are covered, the `<Option<BookOrderKey> as Debug>` and `<Option<PriorityRate> as Debug>` vtables of RE-006-i3915-orderbook-expected-vtables (library code under foundation 281 -> 290); the other counts are unchanged.
Earlier snapshot of 2026-12-23 (run 15): 3 more vtables are covered, the
`VecDeque<Oid>` / `VecDeque<PriorityDequeEntry>` Debug vtables 0x642fdf8, 0x642fd78 and 0x64a38b8 of
RE-006-i3915-orderbook-expected-vtables (library code under orderbook 32 -> 35); the other counts are unchanged.
Earlier snapshot of 2026-12-23 (run 14): 7 more vtables (the `<Option<Cloid> as Debug>`
vtables of RE-006-i3915-orderbook-expected-vtables) and 17 more constants (other lanes) are covered; covering window
components in [coverage.log](coverage.log) are orderbook 958, library code under foundation 281, action-wire 86, exchange 8,
abci 6, the rest as in run 13. Earlier snapshot of 2026-12-23 (run 13): covering window components as printed in [coverage.log](coverage.log) (orderbook 951, library code under foundation 271, action-wire 86, library code under action-wire 33, library code under orderbook 32, foundation 15, assets 11, library code under serialization 8, exchange 7, evm 6, risk 6, library code under storage 6, dex-registry 5, consensus 2, fees 2, serialization 2, bridge 1, l1-shared 1, vaults library 1). Between the run 12 and run 13 snapshots 359 addresses changed covering window, mostly data windows registered by other lanes; the run 12 table read 611, 203, 153 and 135.

Earlier snapshot of 2026-12-23 (run 12): covering window components as printed in [coverage.log](coverage.log)
(orderbook 862, library code under foundation 175, library code under orderbook 24, action-wire 13, library code under
serialization 8, library code under storage 6, foundation 5, action-wire library 2, fees 2, risk 2, serialization 2,
vaults library 1). The breakdown below is the run 11 snapshot. In run 11 the covering windows belong to orderbook (855), library code under foundation (72),
action-wire (9), library code under serialization (8), library code under storage (6), library code under orderbook (7),
foundation (3), risk (2), serialization (2) and fees (1). Since run 10, 54 library `Location` records (window ids
`node115-foundation-deplocation-*`) and 9 `dyn Debug` vtables (`node115-core-dyn-debug-vtable-*`) registered by other
lanes cover addresses of this table. 47 jump tables of orderbook decoders moved from library code under foundation to orderbook
([table-owners](../RE-006-i3915-orderbook-table-owners/README.md)). Of the 124 covered
pointer-table addresses, 102 are serde invalid-length `&str` objects of
[RE-006-i3915-orderbook-expected-strs](../RE-006-i3915-orderbook-expected-strs/README.md) (the classifier calls a
relocated first word a pointer table; such an object is 16 bytes, and the next object often follows directly). 21 are the serde name arrays of
[RE-006-i3915-orderbook-serde-name-arrays](../RE-006-i3915-orderbook-serde-name-arrays/README.md) and 1 is a
RE-009-i3910-storage-relro object. The other 82 pointer-table rows are mostly further `&str` objects with referencing functions of several components and
serde `FIELDS`/`VARIANTS` name arrays (for example `["Alo", "Ioc", "Gtc"]` at 0x6432898). The 611 covered constants are switch and literal `.rodata` windows of the RE-001 rodata packets
(decoder-switch 185, rust-switch 174, rust-literal 97, rust-dispatch 85, rust-vendor-switch 25, decoder-literal 15,
walked-switch 15), 1 storage literal (RE-009-i3910-storage-literals) and 8 serialization diagnostic objects (RE-005-i3907-serialization-diagnostic-objects, which also
covers 1 vtable and 1 `Location`); 3 `Location` records are from RE-001-node115-foundation-base-src-locations; RE-009-i3910-storage-relro covers 2
vtables and 2 `Location` records.
The other `.data.rel.ro` windows are 123 vtables of
[RE-006-i3915-orderbook-expected-vtables](../RE-006-i3915-orderbook-expected-vtables/README.md) (size and alignment
words raw, drop and method words compared as relative relocations to matched slot functions) and the 35 `l1/src/book*` and
`l1/src/slab*` `Location` records of [RE-006-i3915-orderbook-book-locations](../RE-006-i3915-orderbook-book-locations/README.md). The
54 library `Location` records of the foundation dependency-location windows are covered too; the other 75 `Location` records
name files outside the orderbook patterns, and 193 vtables are not covered. Only the first byte of each address is looked up; the size of a
`.rodata` item is not known, so a covered start does not prove the whole item is covered.

## How a vtable is recognised

A row counts as a vtable when the first word is zero or a relocated pointer to an FDE start, the next two words are an
unrelocated size and a power-of-two alignment that divides it, and the fourth word points to an FDE start. Methods are
read until a slot is not such a pointer, another referenced address begins, or a new vtable header fits. A table that
no listed function refers to directly can therefore not extend the one before it by more than that check allows.
Method lists are an upper bound, not a proven trait size.

## Limits

Only RIP-relative `lea` operands and GOT loads are collected. Direct loads such as `movaps xmm0, [rip+x]` and
data reached through other data are missing. The size of each `.rodata` item is unknown.

## Reproduce

```sh
python3 research/work-items/RE-006-i3915-orderbook-data-inventory/data.py
python3 research/work-items/RE-006-i3915-orderbook-data-inventory/slots.py
python3 research/work-items/RE-006-i3915-orderbook-data-inventory/coverage.py
python3 tools/run_tests.py --only test_orderbook_i3915_data_inventory_115.py
```

Needs Capstone 5.0.7. The test also feeds five damaged headers to the recogniser, and each is refused.
Output: [offline.log](offline.log).

## Next

Compare the 42 remaining vtables, eight pointer-table starts, 86 constant starts
and four other data addresses against independently built objects. Resolve the
remaining function owners before using any of these counts as a component total.
