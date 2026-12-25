# Perp book: cancel aggressive orders at the open interest cap, second copies (0x58f6d70, 0x58f73d0)

- Component: orderbook; dependencies: none. Issues: #3915 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `fd25db259c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,234 bytes, 3,080 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x58f6d70` | 1,617 | main | `Perp book: cancel the orders more than 1 % on the aggressive side of a reference price (step cancel_aggressive_orders_at_oi_cap of the block start), c` |
| `0x58f73d0` | 1,617 | main | `Perp book: cancel the orders more than 1 % on the aggressive side of a reference price (step cancel_aggressive_orders_at_oi_cap of the block start), c` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

**What the functions do.** 0x58f6d70 and 0x58f73d0 walk all users of a book (map at book+0xe8: a ring of 0x70-byte rows, or a tree when the
tag word is i64::MIN). For each user they collect the ids of the resting orders and of the waiting orders into a `BTreeSet<u64>` (0x53483d0),
look each id up through the id map (0x4ef4010) and the slab at book+0x80 (0x110-byte entries, tag 2 = vacant), and compute
`limit price / reference price - 1`, negated when the side byte at entry+0xd2 is 1. Pairs of id and user with a result above 0.01 go into a list of
32-byte rows. A second loop cancels each of them with reason 8. The two functions differ only in the cancel function (0x58e0280, 0x58e0fa0).

**What the code shows about the source.**

- The id iterator is a std `Chain` of references, copied at the end: `live.map(|o| &o.oid).chain(waiting.keys())`, bound to a variable, then
  `.copied().collect()`. Written as one expression, one load (state+0x20) stands in another place.
- `L1Map::keys` has no `#[inline]`: it is inlined after the link step only. LLVM then lets the call write straight into the back half of the chain,
  so the back half is stored before the front half. With `#[inline]` the stores come in the other order.
- The user is passed to the cancel function by value (a copy on the stack, passed by pointer). With `&user` the stack slots differ.
- `RawVec::grow_one` of the row list is compiled in the same codegen unit as this function and called through a slot, so the crate is a library crate.
  LLVM then sees that the list does not escape and keeps its length in a register.

**Build devices.** The library crate `book` has 4 codegen units and a thin driver crate links it. `users.rs` holds another user of the id map and
the selector as a function; `every` and `every_ref` in book.rs only shift the split into units. The body of `Book::cancel` is a placeholder with
filler, large enough to stay a call. The unit count and these users say nothing about the node. The markers `CopyA` and `CopyB` are
arbitrary names that only keep the two instances apart. All names are descriptive; types and fields are inferred from
offsets and strides, `wNN` marks words whose use is unknown.

**Where the functions belong.** Both serve perpetual books; there is one instance per compiled copy of the exchange state. Each has one caller:
0x54b66b0 calls 0x58f6d70 (at 0x54b824f) and 0x54a9c70 calls 0x58f73d0 (at 0x54ab89f). Both callers are block start bodies. They take the price from
0x38bb170, or from the 0x60-byte row at dex+0x150 when that gives none, and pass it as the reference price. The third instance is 0x23e4c80 (caller
0x2bdf8f0), not matched here. The step is the one that the node calls `cancel_aggressive_orders_at_oi_cap`; see
[RE-008-i3919-begin-block-active-run](../RE-008-i3919-begin-block-active-run/) and
[RE-008-node115-begin-block-oi-cap-step](../RE-008-node115-begin-block-oi-cap-step/).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 6 different body; 3 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<u64, usize, rustc_hash::FxBuildHasher>>::get_index_of::<u64>` | `0x4ef4010` | IndexMap book slot position (RE-006-slot-map-4e37a10) | different body: 290 bytes built, 319 in the node |
| `<alloc::collections::btree::set::BTreeSet<u64> as core::iter::traits::collect::FromIterato` | `0x53483d0` | BTreeSet<u64>::from_iter over a 152-byte iterator: collect, inlined insertion so (RE-006-i3915-orderbook-relocations-wave2) | different body: 335 bytes built, 468 in the node |
| `<book::book::Book<book::book::CopyA>>::cancel` | `0x58e0280` | Book::cancel order and its child orders, user passed by reference, instance A (R (RE-006-node115-orderbook-p03-lifecycle) | different body: 624 bytes built, 1120 in the node |
| `<book::book::Book<book::book::CopyB>>::cancel` | `0x58e0fa0` | Book::cancel order and its child orders, user passed by reference, instance B (R (RE-006-i3915-orderbook-relocations-wave2) | different body: 624 bytes built, 1120 in the node |
| `<alloc::collections::btree::map::IntoIter<u64, alloc::collections::btree::set_val::SetValZ` | `0x51e1590` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 850 bytes built, 834 in the node |
| `<alloc::collections::btree::map::Iter<[u8; 20], book::book::UserState> as core::iter::trai` | `0x5135280` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 508 bytes built, 540 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-book-far-cancel/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-book-far-cancel/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
