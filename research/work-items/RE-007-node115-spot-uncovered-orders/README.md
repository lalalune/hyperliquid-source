# Spot order planned without enough balance: cancel the resting orders that spend the same token (three copies)

- Component: risk; dependencies: none. Issues: #3916 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `4136e525b3`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,162 bytes, 2,990 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bb33a0` | 1,054 | main | `Spot order planned without enough balance: cancel the resting orders of the user that spend the same token, short state (0x2bb33a0)` |
| `0x547ddf0` | 1,054 | main | `Spot order planned without enough balance: cancel the resting orders of the user that spend the same token, long state (0x547ddf0)` |
| `0x547e210` | 1,054 | main | `Spot order planned without enough balance: cancel the resting orders of the user that spend the same token, short state, second copy (0x547e210)` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

**What the function does.** `fn(user: [u8; 20], order: &SpotOrder, reply: &Option<Vec<..>>, state: &mut State)`. It is the first call of the spot routing
wrappers (0x22e7620 and 0x22e7ad0 call 0x2bb33a0; 0x5af0760 and 0x5af1060 call 0x547ddf0; 0x5af0be0 and 0x5af14e0 call 0x547e210).
RE-010-node115-exchange-spot-preprocess describes the same decision sequence from an interpreter; the complete functions are matched here for the first time.

1. Nothing happens unless the switch at state +0xa72 (+0x15e2 in the long layout) is set, the reply is present (first word not `i64::MIN`), the byte at order
   +0x19 is 2, the byte at +0x10 is 1, 2 or 3, and the order has a size (`Option<u64>` at +0).
2. 0x3c479c0 gives the token that the order spends and the amount: pair at +0x28, side at +0x30, price at +0x20. An amount that overflows ends the function.
3. 0x3bf4fa0 on the spot clearinghouse (state +0x80) tells whether the balance covers the amount. If it does, nothing happens.
4. The account class (user row +0x3c, five values) must allow the step: class 4 needs the switch at +0x7b8; the others need the switch at +0x7b9 or a class below 2.
5. If the token has a clear flag in a map of the spot metadata (0x3c4a8c0), all spot books whose pair contains the token are taken; otherwise the books of the pair list of the token
   (`Vec` at token row +0x50). From these books the orders of the user that spend the token are collected as (pair, order id).
6. The user row gets the number of collected orders added to its counter at +8 (saturating) and the block time at +0x30, also when the list is empty.
7. Each order is cancelled with reason 39 (0x2c31ae0). An error of a cancellation is dropped.

**Observed**: offsets, sizes, constants, call targets, the panic location `l1/src/spot_meta.rs:119:33` (`unwrap` of a token row). **Inferred**: all type and field names.

**Component.** The owner table names `assets` only because of that one inlined location. All six callers belong to `risk` by their own locations
(`l1/src/spot_clearinghouse/cl_trait.rs`), and nothing else calls these functions, so the windows are registered as `risk`.

**What the source shape shows.**
- The node's stack frame tells where functions were inlined. The two iterators that are collected in the two arms of step 5 share a slot, but share it with nothing that
  follows, and the `FlatMap` shares its slot only with temporaries before step 5. That happens when steps 5 to 7 are a function of their own that LLVM inlines: it gives the
  temporaries of the inlined body a lifetime from their first use to the end of that body.
- Steps 1 to 4 are another inlined function that takes the user by value: its copy is made before the first test. The two tests of step 4 stay separate
  branches because the end of life of this copy lies between them.
- Pair, side and price are read before the size is tested. So the size is passed on as an `Option` and tested in a helper.
- `matches!(tif, 1 | 2 | 3)` is a branch of its own. A range test is merged with the other tests, which raises the block frequency of the loop above the limit for its
  alignment and adds a 5-byte `nop`.
- The sum of step 6 is a checked addition with a saturating one as its fallback (two equal `cmov`).

**Build devices**: `#[inline(never)]` on the function and on the stand-ins for its callees; the crates `meta` (spot metadata and balances, called across a crate boundary) and `l1err`
(a 0x70-byte error whose drop glue may write); stand-in types with the observed offsets; one source with a constant parameter for both state layouts. The iterator types
of step 5 are those of RE-006-node115-user-side-flatmap. The three functions are equal at 8, 12 and 16 codegen units; at 1 unit the callees are inlined.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 27 referenced symbols: 20 different body; 4 equal body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 460 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 460 bytes built, 842 in the node |
| `<node115_spot_uncovered_orders::state::UserInfos>::entry` | `0x2b6e6b0` | indexmap (1.9.3,2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$5entry17h020a1 (RE-002-node115-indexmap-entry-sites-link) | different body: 67 bytes built, 157 in the node |
| `<node115_spot_uncovered_orders::state::UserInfos>::entry` | `0x4ef49e0` | indexmap (1.9.3,2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$5entry17h020a1 (RE-002-node115-indexmap-entry-sites-link) | different body: 67 bytes built, 157 in the node |
| `<node115_spot_uncovered_orders::state::State<424>>::cancel_spot` | `0x2c31ae0` | spot_cancel::m: cancel one spot order, push the batch marker, commit events (RE- (RE-006-node115-orderbook-ws-thinlto) | different body: 39 bytes built, 392 in the node |
| `<node115_spot_uncovered_orders::state::State<424>>::cancel_spot` | `0x5573bb0` | spot_cancel::m2: cancel one spot order, push the batch marker, commit events (RE (RE-006-node115-orderbook-ws-thinlto) | different body: 39 bytes built, 392 in the node |
| `<node115_spot_uncovered_orders::state::State<424>>::user_info` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 68 bytes built, 367 in the node |
| `<node115_spot_uncovered_orders::state::State<424>>::user_info` | `0x55e8c30` | Exchange user-info lookup: users map at exchange+0x968 (IndexMap::get, not inlin (RE-010-node115-exchange-user-info-central) | different body: 68 bytes built, 117 in the node |
| `<node115_spot_uncovered_orders::state::State<3352>>::cancel_spot` | `0x5573680` | spot_cancel::l: cancel one spot order, push the batch marker, commit events (RE- (RE-006-node115-orderbook-ws-thinlto) | different body: 39 bytes built, 392 in the node |
| `<node115_spot_uncovered_orders::state::State<3352>>::user_info` | `0x55e8cb0` | Exchange user-info lookup: user map at exchange+0x14d8 (IndexMap::get, not inlin (RE-010-i3924-exchange-user-info) | different body: 68 bytes built, 117 in the node |
| `<node115_spot_uncovered_orders::state::Entry>::or_default` | `0x26f6bd0` | nothing | different body: 66 bytes built, 1054 in the node |
| `<node115_spot_uncovered_orders::state::Entry>::or_default` | `0x582c250` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h3 (RE-002-node115-indexmap-wave21-default-link) | different body: 66 bytes built, 164 in the node |
| `<alloc::vec::Vec<(usize, &node115_spot_uncovered_orders::books::Book)> as alloc::vec::spec` | `0x234c8e0` | Spot books matching either token (RE-004-node115-spot-pair-books) | same length, 379 fixed bytes differ |
| `<alloc::vec::Vec<(usize, &node115_spot_uncovered_orders::books::Book)> as alloc::vec::spec` | `0x5b85800` | Vec<(usize, &Item)>::from_iter(items.iter().filter(/it/ [toks[it.tok].id, toks[i (RE-004-node115-token-pair-filter-collect) | different body: 506 bytes built, 501 in the node |
| `<alloc::vec::Vec<(usize, &node115_spot_uncovered_orders::books::Book)> as alloc::vec::spec` | `0x5b85800` | Vec<(usize, &Item)>::from_iter(items.iter().filter(/it/ [toks[it.tok].id, toks[i (RE-004-node115-token-pair-filter-collect) | different body: 506 bytes built, 501 in the node |
| `<alloc::vec::Vec<(usize, &node115_spot_uncovered_orders::books::Book)> as alloc::vec::spec` | `0x2360700` | l1/books stored spot book indices collected into (index, &book) pairs (RE-006-node115-spot-book-refs) | different body: 315 bytes built, 307 in the node |
| `<alloc::vec::Vec<(usize, u64)> as alloc::vec::spec_from_iter::SpecFromIter<(usize, u64), c` | `0x5b838c0` | alloc Vec<(u64, u64)>::from_iter (SpecFromIterNested) of the user-side FlatMap o (RE-006-node115-user-side-flatmap) | different body: 601 bytes built, 654 in the node |
| `<alloc::vec::Vec<(usize, u64)> as alloc::vec::spec_from_iter::SpecFromIter<(usize, u64), c` | `0x5b838c0` | alloc Vec<(u64, u64)>::from_iter (SpecFromIterNested) of the user-side FlatMap o (RE-006-node115-user-side-flatmap) | different body: 601 bytes built, 654 in the node |
| `meta::SpotClearinghouse::covers` | `0x3bf4fa0` | SpotClearinghouse hold-plus-wei within total guard (RE-007-i3916-risk-relocations-wave1) | different body: 40 bytes built, 378 in the node |
| `meta::SpotMeta::has_clear_flag` | `0x3c4a8c0` | Spot metadata token present with clear flag (RE-004-token-flag-115) | different body: 43 bytes built, 238 in the node |
| `meta::SpotMeta::spent_token_and_wei` | `0x3c479c0` | spot_meta::spent_token_and_wei (RE-004 i3908-b3 reconstruction; lead l1/src/spot (RE-004-i3908-b3-balance-and-spend-values) | different body: 297 bytes built, 277 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-spot-uncovered-orders/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-spot-uncovered-orders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
