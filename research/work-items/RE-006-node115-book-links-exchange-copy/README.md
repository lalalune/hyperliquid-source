# Order links of the book: cancel with children, cancel the peer, pair, detach and adopt (third copy, 0x23cd000 to 0x23e4c80)

- Component: orderbook; dependencies: none. Issues: #3915 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b619fafb47`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 10 complete functions of the node (15,603 bytes, 15,111 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23cdb30` | 1,081 | main | `Book: cancel an order after its child orders, user by reference, perp copy` |
| `0x23cdf70` | 1,126 | main | `Book: cancel an order after its child orders, user by value, spot copy` |
| `0x23d2790` | 1,725 | main | `Book: make two orders of a user the peers of each other, perp copy` |
| `0x23d2e50` | 1,725 | main | `Book: make two orders of a user the peers of each other, spot copy` |
| `0x23d3af0` | 1,604 | main | `Book: clear the peer link of an order and of its peer, spot copy` |
| `0x23d4140` | 1,604 | main | `Book: clear the peer link of an order and of its peer, perp copy` |
| `0x23df180` | 2,198 | main | `Book: add child orders to an order and set their parent link, spot copy` |
| `0x23dfa20` | 2,198 | main | `Book: add child orders to an order and set their parent link, perp copy` |
| `0x23e4340` | 1,171 | main | `Book: cancel the peer of an order unless it is in a skip set, perp copy` |
| `0x23e47e0` | 1,171 | main | `Book: cancel the peer of an order unless it is in a skip set, spot copy` |

Builds: `main` is `harness/Cargo.toml`, target `node115_book_links_exchange_copy`, 16 units.

## What the functions do

Observed in the code of node #115 (names are inferred):

| Function | Bytes | Effect |
|---|---:|---|
| 0x23cdb30 (perp), 0x23cdf70 (spot) | 1,081 / 1,126 | Look an order up by user and id. If it is missing return 0. Otherwise copy its list of child ids, call the same function for each child, call the removal function (0x23ce3e0 or 0x23d0600) with the same reason and return 2. The first one takes the user by reference, the second one by value. |
| 0x23e4340 (perp), 0x23e47e0 (spot) | 1,171 | If the word at terms +0x20 is 1 and the id at +0x28 is not in the passed set: detach that order (0x23d4140 / 0x23d3af0), then cancel it (0x23cdb30 / 0x23cdf70) with reason 11. If it is in the set, only a lazy static at 0x64f01c0 is forced. |
| 0x23d4140 (perp), 0x23d3af0 (spot) | 1,604 | Set the word at terms +0x20 to 0. If it was 1, look the order at +0x28 up for the same user and set its word to 0 too. |
| 0x23d2790 (perp), 0x23d2e50 (spot) | 1,725 | Store 1 and the id of the other order at terms +0x20 / +0x28 of two orders. |
| 0x23dfa20 (perp), 0x23df180 (spot) | 2,198 | Take a vector of ids by value. Append each id to the child list of an order unless it is already there, then store 1 and the id of that order at terms +0x10 / +0x18 of each child. |

Perp and spot: 0x23cdb30 is called by the perp cancel 0x2c31910 and 0x23cdf70 by the spot cancel 0x2c31ae0. For pair and adopt the kind follows
from 0x2c26ca0, which calls 0x23ce3e0 and 0x23e6ce0 on one path and 0x23d0600 and 0x23e6740 on the other.

These are the same operations as in RE-006-node115-orderbook-p03-lifecycle (0x58e0000 to 0x58f7000). In this copy the id map lookup is compiled
into every function, and the child list is copied without a capacity check.

## Layout the code shows

- Id map at book +0: entries at +8, length at +0x10, 24-byte entries (hash, id, slab index). The hash of an id is
  `rotate_left(id * 0xf1357aea2e62a9c5, 20)`, which is rustc-hash 2.
- Slab at book +0x80: entries at +0x88, length at +0x90, 0x110-byte slots, first word 2 = empty, terms at +0x20, user (20 bytes) at +0xf8.
- Users at book +0xe8: sorted ring or tree, selected by 0x8000000000000000 in the capacity word. Ring rows have 0x70 bytes, the state 0x58.
  The state holds the waiting orders of the user at +0x20, again as ring (0xe0-byte rows) or tree (0xd8-byte values).
- A waiting order holds its terms at +8 when its first word is 2, else at +0.
- Terms: parent link at +0x10 (word, id), peer link at +0x20 (word, id; the word is compared with 1 as a whole, so it has at least three values),
  child ids at +0x30 (capacity, pointer, length).

## What decided the match

- The lookup must be a `match` with one arm per map. With an early `return` for the id map 0x23d3af0 is equal too, but
  0x23d2790 is 16 bytes too short and 0x23e4340 keeps six spill slots in another order. That was the open difference of
  RE-006-node115-order-rel-candidates (29 bytes); its two rows are replaced by this packet and kept in the registry as `prior_candidate`.
- `L1Map::get` and `get_mut` have no attribute. They are inlined at the link step, and the two ring searches below them (97 and 105 instructions)
  are over the import limit of 70 at that depth, so the callers do not see the bodies of the searches. With `#[inline]` on the two map methods the
  search over users was imported, and LLVM dropped the copy of the user that the node makes.
- The child list is copied with `children[..children.len()].to_vec()` and consumed by value. The length read through `Vec::len` removes the
  capacity check that `clone()` and `to_vec()` alone keep. Other spellings with the same effect are possible.
- The panic location `indexmap/src/map.rs:762:26` fits indexmap 2.10.0, not 2.7.1.

## Build devices, not recovered source

- 16 codegen units, `#[inline(always)]` on the three lookups, `#[inline(never)]` on the compared functions.
- `Perp` and `Spot` are empty marker types. Without them the twins would be merged into one body.
- The crate `order_ids` grows a list of ids itself, so that `RawVec::grow_one` for this element type belongs to another crate and is called
  through the global offset table, as in the node.
- `cancel::remove` is a placeholder for 0x23ce3e0 and 0x23d0600. `drive_ref` and `drive_value` are the only callers of the two private peer
  functions, which makes LLVM pass the set as root and height.
- `Book`, `BookOrder`, `Terms`, `UserState` and `Waiting` are stand-ins with the offsets above. Fields named `wNN` and all padding are not studied.

## Open

The removal functions 0x23ce3e0 (8,730 bytes) and 0x23d0600 (8,586 bytes), and the callers 0x23e6740, 0x23e6ce0, 0x23ebea0, 0x23f0a80 and 0x2c28f20.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 16 equal body; 3 different body; 2 static or table; 2 not compiled by this harness; 2 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_book_links_exchange_copy::cancel::remove::<node115_book_links_exchange_copy::Perp>` | `0x23ce3e0` | nothing | different body: 87 bytes built, 8730 in the node |
| `node115_book_links_exchange_copy::cancel::remove::<node115_book_links_exchange_copy::Spot>` | `0x23d0600` | nothing | different body: 87 bytes built, 8586 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bbcd0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h3 (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-book-links-exchange-copy/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-book-links-exchange-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
