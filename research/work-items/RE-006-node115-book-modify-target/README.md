# Order a modify request names: lookup and checks (0x23e7280, 0x23e7940, 0x58f9270, 0x58f9900)

- Component: orderbook; dependencies: none. Issues: #3915 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5607ddb552`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (6,796 bytes, 6,611 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23e7280` | 1,726 | main | `Book: find the order a modify request names and check that the new order may replace it, perp, third copy` |
| `0x23e7940` | 1,726 | main | `Book: find the order a modify request names and check that the new order may replace it, spot, third copy` |
| `0x58f9270` | 1,672 | book | `Book: find the order a modify request names and check that the new order may replace it, spot, second copy` |
| `0x58f9900` | 1,672 | book | `Book: find the order a modify request names and check that the new order may replace it, perp, second copy` |

Builds: `main` is `harness/Cargo.toml`, target `node115_book_modify_target`, 16 units; `book` is `harness/Cargo.toml`, target `node115_book_modify_target`, 5 units.

## What the functions do

Observed in the code of node #115 (names are inferred). 0x23e7280 (perp) and 0x23e7940 (spot), 1,726 bytes, are in the third copy of the book;
0x58f9900 (perp) and 0x58f9270 (spot), 1,672 bytes, in the second. Arguments: result, book, user (20 bytes by pointer), order name, a flag, new order.

1. The order name is an id (first byte 0, id at +8) or a client id (16 bytes at +1). A client id goes through the maps at book +0x38: 0x4716950 finds the
   user, 0x4716730 the client id in the map at +0x38 of that entry.
2. If the user has a waiting order with this id and its first word is not 2 (a trigger order, not a child), the result is error 0x3c.
3. The order is looked up: id map and slab, or the waiting orders of the user. If it is missing the result is `Ok(None)` when the flag is set, else error 0x3b.
4. Error 0x3c when reduce-only (+0xa0 against +0x31 of the new order) or side (+0xb2 against +0x30) differ, or when the new order is a limit order
   (byte +0x19 is 2) and the old one has a parent (+0x10).
5. With the flag set the result is the id and a clone of the terms (0x2455120 / 0x59678c0).
6. Without it a waiting order must not become a limit order, and a resting order must stay one. The time in force at +0x10 of the new order then goes through a
   jump table: 0 passes, 2 is rewritten to 0, 1, 3 and 4 are refused with 0x3c.

The kind of market comes from the callers, since both functions of a pair have the same bytes. 0x2c26ca0 (third copy) and 0x555d440 (second copy) resolve
the asset with 0x46aac00, which stores 1 beside the index when the number belongs to a spot pair, and test that word (+0x4c, +0x51). The path for
any other value looks up the book through 0x2c68a80 / 0x55e9f00, which divides the asset by 10,000 to find the perp dex, and passes the result straight to
0x23e7280 (+0x22d) / 0x58f9900 (+0x22f). The path for the value 1 calls 0x23e7940 (+0x4c7) / 0x58f9270 (+0x4d9). An earlier version of this packet had all
four the other way round, after the kind that RE-006-node115-orderbook-p03-modify-58f9270 gives.

The rows of the second copy replace the unequal rows of RE-006-node115-orderbook-p03-modify-58f9270 (394 and 391 of 398 instructions equal there).

## What decided the match

- `L1Map::get` has no attribute and is inlined at the link step, as in RE-006-node115-book-links-exchange-copy. With that the id is stored before the first
  lookup and the spill slots agree, the two gaps of the earlier packets.
- The test for a waiting trigger order is written in the function itself, so the id is a local variable whose address is taken.
- The match on the order name tests for the id variant first (`cmp byte [rcx], 0`). A plain match on both variants compares with 1.
- The user is passed on by value to the map of the users, so that the map address is computed before the user is copied.
- The parent word is read as a two-valued tag (`and dl, byte [rsi+0x10]`), so the parent link is an `Option`.
- The condition on the parent comes before the test for a limit order. The other order gives 1,729 bytes.

## Build devices, not recovered source

- One source, two builds: 16 codegen units for the third copy, 5 units for the second copy.
- `#[inline(always)]` on the lookups, `#[inline(never)]` on the compared function. `Spot` holds a word, so that LLVM does not merge the twins.
- `UserMap::get` and `CloidMap::get` are placeholders for the two map lookups; `Terms::clone` is a function of its own.
- The modules `links` and `extra` and the function `more_ids` are taken from RE-006-node115-book-links-relink. They move the split into codegen units and are not compared.
- `Book`, `Terms`, `NewOrder`, `OrderType` and `L1Err` are stand-ins with the offsets and tag values above. Fields named `wNN` are not studied.

## Open

The callers 0x2c26ca0, 0x555d440 and 0x555f0d0.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 9 equal body; 6 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<u64, usize, rustc_hash::FxBuildHasher>>::get_index_of::<u64>` | `0x4ef4010` | IndexMap book slot position (RE-006-slot-map-4e37a10) | different body: 290 bytes built, 319 in the node |
| `<indexmap::map::core::IndexMapCore<u64, usize>>::get_index_of::<u64>` | `0x26f5c10` | indexmap (2.5.0) _ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of1 (RE-002-node115-indexmap-wave4-link) | different body: 231 bytes built, 244 in the node |
| `<node115_book_modify_target::book::UserMap>::get` | `0x4716950` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17h4125735fd11a8 (RE-002-node115-indexmap-key-link) | different body: 78 bytes built, 215 in the node |
| `<node115_book_modify_target::book::CloidMap>::get` | `0x4716730` | indexmap 2.7.1 IndexMap::get for the client order id tracker map, 16-byte fixed- (RE-002-i11389-cloid-tracker-maps) | different body: 78 bytes built, 188 in the node |
| `<node115_book_modify_target::book::Terms as core::clone::Clone>::clone` | `0x2455120` | orderbook <OrderCore as Clone>::clone, derive(Clone) of the 0xb8-byte resting-or (RE-006-node115-order-core-clone) | different body: 641 bytes built, 592 in the node |
| `<node115_book_modify_target::book::Terms as core::clone::Clone>::clone` | `0x59678c0` | <order::OrderCore as core::clone::Clone>::clone [probe names] (RE-006-node115-order-core-clone-units) | different body: 641 bytes built, 703 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-book-modify-target/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-book-modify-target/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
