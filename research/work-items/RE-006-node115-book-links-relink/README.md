# Order links of the book: take over the links of an earlier order, and add child orders (0x23e6740 to 0x58f926e)

- Component: orderbook; dependencies: none. Issues: #3915 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ffb93d8c1c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (9,618 bytes, 9,253 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23e6740` | 1,434 | main | `Book: take over the links of an earlier order's terms: keep the child ids that still exist, then link parent, peer and children, spot, third copy` |
| `0x23e6ce0` | 1,434 | main | `Book: take over the links of an earlier order's terms: keep the child ids that still exist, then link parent, peer and children, perp, third copy` |
| `0x58edb20` | 2,033 | book | `Book: add child orders to an order and set their parent link, perp, second copy` |
| `0x58ee320` | 2,033 | book | `Book: add child orders to an order and set their parent link, spot, second copy` |
| `0x58f87f0` | 1,342 | book | `Book: take over the links of an earlier order's terms: keep the child ids that still exist, then link parent, peer and children, perp, second copy` |
| `0x58f8d30` | 1,342 | book | `Book: take over the links of an earlier order's terms: keep the child ids that still exist, then link parent, peer and children, spot, second copy` |

Builds: `main` is `harness/Cargo.toml`, target `node115_book_links_relink`, 16 units; `book` is `harness/Cargo.toml`, target `node115_book_links_relink`, 5 units.

## What the functions do

Observed in the code of node #115 (names are inferred):

| Function | Bytes | Effect |
|---|---:|---|
| 0x23e6740 (spot), 0x23e6ce0 (perp) | 1,434 | Arguments: book, user (20 bytes by pointer), id, terms (0xb8 bytes by pointer, owned). Read the links at terms +0x10 to +0x47. Walk the child ids and keep those for which the lookup 0x23dd990 / 0x23dd660 finds an order of the user; the list is compacted in place. If the parent word at +0x10 is 1, call 0x23df180 / 0x23dfa20 (add child orders) with the parent id and a new list that holds the id of the order. If the peer word at +0x20 is 1 and the order at +0x28 exists for the user, call 0x23d2e50 / 0x23d2790 (make two orders peers). Then call the add function with the order itself and the kept child ids, and free the list at terms +0x58. |
| 0x58f87f0 (perp), 0x58f8d30 (spot) | 1,342 | The same function in the second copy of the book. Callees 0x58ec190 / 0x58ebea0, 0x58edb20 / 0x58ee320 and 0x58e48e0 / 0x58e4300. |
| 0x58edb20 (perp), 0x58ee320 (spot) | 2,033 | Take a list of ids by value. Append each id to the child list of an order unless it is there already, then store 1 and the id of that order at terms +0x10 / +0x18 of each child. The third copy of this function is 0x23dfa20 (perp) / 0x23df180 (spot) (RE-006-node115-book-links-exchange-copy). |

The kind of market comes from the callers, since both functions of a pair have the same bytes. 0x2c26ca0 (third copy) and 0x555d440 (second copy)
resolve the asset with 0x46aac00, which stores 1 beside the index when the number belongs to a spot pair, and test that word (+0x4c, +0x51). The
path for any other value looks up the book through 0x2c68a80 / 0x55e9f00, which divides the asset by 10,000 to find the perp dex, and later calls
0x23e6ce0 (+0xce2) / 0x58f87f0 (+0xc99). The path for the value 1 takes the book from 0x22e7590 / 0x5af06d0, which index one list with the pair number, and
calls 0x23e6740 (+0x150f) / 0x58f8d30 (+0x14c8). The kinds of the callees 0x58ec190, 0x58edb20, 0x58e48e0 (perp) and 0x58ebea0, 0x58ee320, 0x58e4300
(spot) follow from that. An earlier version of this packet had the second copy the other way round, after the labels "kind inferred" of 0x58e48e0 and 0x58e4300 in
RE-006-node115-orderbook-p03-lifecycle.

The four rows of the second copy replace the unequal rows of RE-006-node115-orderbook-p03-link-adopt-58edb20. That packet had the add function
at the right length with ten bytes different, and the other one 13 bytes too short.

## Layout the code shows

- Id map at book +0: entries at +8, length at +0x10, 24-byte entries (hash, id, slab index).
- Slab at book +0x80: entries at +0x88, length at +0x90, 0x110-byte slots, first word 2 = empty, terms at +0x20, user at +0xf8.
- Users at book +0xe8: sorted ring or tree. Ring rows have 0x70 bytes, the state 0x58, with the waiting orders at +0x20.
- Terms: parent word and id at +0x10, peer word and id at +0x20, child ids at +0x30, an optional list of 32-byte rows at +0x58.
- The lookup returns a pointer and a byte: 0 or 1 = where the order was found, 2 = no such order.

## What decided the match

- The closure of `retain` asks a function that returns the terms alone (`find::terms`, a `map` over the lookup). `Vec::retain` marks the
  first removal as unlikely. If the closure tests the lookup directly, that hint survives and LLVM moves the second loop of
  `retain` to the end of the function. Through the `map`, the branch comes from the closure and carries no weight, as in the node.
- In the landing pad the node calls the drop function of the optional list (0x243a3f0) with a pointer, while the normal path has the same code
  inline. LLVM does this when the address of that drop function is taken in the same codegen unit (`links::glue`): the pointer argument cannot be
  turned into values, and the call then costs 45, which is the limit for a cold call.
- The parent link has a third variant whose arm calls an empty function marked `#[cold]`. Without it everything is equal except that the
  stack slots of the parent word and the peer word are swapped, in all four functions. The slots are ordered by spill weight, two weights differ
  in the last bit only, and any small change of a branch weight before the walk turns the order round. The arm changes the weight of the parent
  test from 1:1 to 2001:2000. This is a device, not a finding: 0x23e7280 and 0x58f9270 read the parent word as a two-valued tag
  (RE-006-node115-book-modify-target). What gives the node a slightly different weight before the walk is not known.
- Second copy: `IndexMap::get_index_of` must stay a function beside `get`, with the id passed by value. This needs further users of the id map
  (`more_ids`). The two frees in the landing pads of the add function stay apart at 5 units only.

## Build devices, not recovered source

- One source, two builds: 16 codegen units for the third copy (8 to 16 give the same code), 5 units for the second copy.
- `#[inline(always)]` on the two lookups, `#[inline(never)]` on the compared functions.
- `Spot` holds a word, so that the two kinds of book differ in size. Otherwise LLVM merges the twins.
- `links::glue`, `more_ids` and the module `extra` are further users of helpers. They are linked, not compared.
- The crate `order_ids` grows a list of ids itself, so that `RawVec::grow_one` for this element type belongs to another crate and is called
  through the global offset table, as in the node.
- `Book`, `BookOrder`, `Terms`, `UserState` and `Waiting` are stand-ins with the offsets above. Fields named `wNN` and all padding are not studied.

## Open

The callers 0x2c26ca0 (third copy), 0x555d440, 0x555f0d0, 0x5561980 and 0x55650b0 (second copy).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 31 referenced symbols: 25 equal body; 2 not compiled by this harness; 2 import; 1 static or table; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bbcd0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h3 (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-book-links-relink/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-book-links-relink/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
