# RE-001 #3917: ten BTreeSet collects and an insertion sort

Component `bridge` worker packet for issue #3917. The eight `Key` collects and their sort are called from
`action-dispatch` code, the collect-selection callers at 0x50fa0d0, 0x50fae20 and six more, so those windows are
attributed there; the two address sets below have other callers. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Twenty-nine complete #115 FDEs, 11,610 bytes, match nine probe programs outside 228 bound operands (eleven, 3,429 bytes,
until 2026-12-18; the two `refs` collects were added then, the three firewall address collects, five order-id
collects and one more address collect on 2026-12-19, and three collects of the `pairl` library and the `acopy` collect on 2026-12-22, and the two account-deficit functions and the quote-token set of `pairl` on 2026-12-24, see below). In the first program,
`sets`, two compiled bodies equal nine of them, 2,579 bytes, outside their relocation operands: eight copies of
`BTreeSet<Key>::from_iter` (244 bytes each, one per source iterator) and the insertion sort they share at 0x53e8770
(627 bytes). No function is raw-equal: 59 operands are bound one by one in `records.json`, including the three jump
tables of the sort, whose 15 entries are checked against the linked case addresses.

The key is a 16-byte enum with derived ordering:

    enum Side { X(u64), Y(u64) }
    enum Key { A(u64), B(Side), C(u64), D, E(u8) }

The sort shows it: a five-way jump table on the niche tag at +0, `u64` payloads compared at +8 in three variants,
a byte in the fifth, and the inner `Side` tag compared before its payload.

## Two address sets

The second program, `addrs`, collects `[u8; 20]` keys. Its `BTreeSet<[u8; 20]>::from_iter` equals two more complete
FDEs, 0x451d490 and 0x451d7f0, 425 bytes each, outside 9 operands. Here the insertion sort 0x436ebb0 keeps its four
arguments and `driftsort_main` 0x36fe7d0 is again called through the GOT, from the `s5` sort in `keys`. The program
uses the profile setting of 16 codegen units. 0x451d490 is called only from the gossip configuration code at
0x2cbfd10 and is attributed to `node-runtime`; 0x451d7f0 has eight callers in bridge, staking and foundation code
and is attributed to `l1-shared`.

## Two reference sets (added 2026-12-18)

The third program, `refs`, collects `&u64` from an 80-byte iterator. Its `BTreeSet<&u64>::from_iter` equals two more
complete FDEs, 0x5346dd0 and 0x5348e90, 268 bytes each, outside 7 operands each (240 bytes equal). The element type is
read from the sort #115 calls, 0x53f0d90 (already registered): 8-byte elements compared by the `u64` they point to
(`cmp r8, [r9]` after loading through both pointers). Any `&T` whose order is one `u64` compare gives the same code; the
probe uses `&u64`. The iterator type is not recovered, only its size (the 0x50-byte copy). As with the `Key` sets, the
sort is called with two arguments and `driftsort_main::<&u64>` 0x4f3a3e0 through the GOT, which the probe gets from
`keys::sorts::s7` under `-Zshare-generics=yes` and from 5 codegen units for `refs` with two `vecs!` fillers (with all 16
fillers, or at other unit counts, the sort lands in another unit and keeps four arguments: 275 or 278 bytes). Callers:
0x54b66b0 and 0x54a9c70, exchange code (owners table: `component:exchange`, callers-first-party); the windows are
registered as `foundation` with dependency `rust-alloc`, like the `Key` collects. Their `Vec::from_iter` callees
0x5b89b80 and 0x5b6fa00 and the bulk build 0x51d1410 are bound by address, not compared here.

## Three firewall address sets (added 2026-12-19)

Two more programs, `quads` and `nrefs`, each built with 5 codegen units, give three collects called from the node's
firewall check at 0x4d56d10 (owners table: `component:node-runtime`, rule `own-location`, node/src/firewall_ips.rs:63;
that function references the strings `firewall does not match validators`, `abci_minus_firewall` and
`firewall_minus_abci` and calls `BTreeSet::difference` 0x5428670 twice).

* `BTreeSet<[u8; 4]>::from_iter` equals 0x5346a40 and 0x5349480, 403 bytes each, outside 9 operands each (367 bytes
  equal). The element is read from the sort #115 calls, 0x53f0bb0 (already registered): 4-byte elements loaded as
  dwords and compared after `bswap`, that is in big-endian byte order, and the `Peekable` state of the dedup iterator
  is a byte tag (`mov byte [rsp+0x60], 2`), so the element has alignment 1. `[u8; 4]` and `std::net::Ipv4Addr` both
  have this layout and order; that it is `Ipv4Addr` is an inference from the caller, not shown by these bytes.
  The 72-byte source iterator's type is not recovered.
* `BTreeSet<&u32>::from_iter` equals 0x5345ca0, 247 bytes, outside 8 operands (215 bytes equal). Its sort 0x53eba00
  (already registered) loads through both pointers and compares the dwords unsigned without `bswap`, so the pointee
  orders as one `u32`. The 160-byte source iterator is copied with `memcpy`; its type is not recovered. #115 calls
  this collect twice from 0x4d56d10, and it keeps `mov rax, rbx` (it returns its out pointer), which a unit-local copy
  drops. The probe gets the same code by calling the same instantiation from a second module (`other::extra`), a build
  device, and by having two `&u32` collects, which keeps `bulk_build_from_sorted_iter` 0x51d17d0 out of line.

These three are std generics and are registered as `node-runtime` with dependency `rust-alloc`. Their `Vec::from_iter`
callees 0x5b8daf0, 0x5b91e90 and 0x5b94720 and the bulk builds 0x4cd1160 and 0x51d17d0 are bound by address, not
compared here. The `driftsort_main` calls go through the GOT (slot values 0x4f3f270 and 0x4f3c040); the probe gets
them from `keys::sorts::s8` and `s9` under `-Zshare-generics=yes`. The codegen-unit sweep (2 to 7 for each crate;
5 is the only setting where both match) is in `offline.log`.

## Five order-id sets (added 2026-12-19)

The program `oids`, built with 5 codegen units, gives three `BTreeSet<u64>::from_iter` bodies that equal five more
complete FDEs. All five are called only from order-book code (owners table: `component:orderbook`, rule
`callers-first-party`), for example the book's user order iterator at 0x58ef290 and its cancellation id selection at
0x5913270. Unlike the other sets, the insertion sort is inlined into the collect (an unsigned `u64` compare,
`cmp rax, rsi` / `jb`), and `driftsort_main::<u64>` is called through the GOT (slot value 0x4f3b740), from
`keys::sorts::s10`. The bulk build 0x51d18c0 is bound by address.

* 0x5346be0 and 0x5346fe0, 489 bytes each, outside 6 operands (465 bytes equal): an 80-byte source iterator, both
  calling the same `Vec::from_iter` 0x5b84420.
* 0x5346040 and 0x53483d0, 468 bytes each, outside 7 operands (440 bytes equal): a 152-byte source iterator copied with
  `memcpy`, calling `Vec::from_iter` 0x5ba2d60 and 0x5b712f0.
* 0x5345a40, 602 bytes, outside 7 operands (574 bytes equal): `rows.iter().map(|r| r.id)` over 32-byte rows whose
  first field is the `u64`; the vector is allocated and filled inline (four rows per loop step) from the slice bounds
  passed in `rsi`/`rdx`. Row type and field name are not recovered beyond size and offset.

The source iterators of the first four are not recovered, only their sizes. `other::extra` (a second caller of the
`oid_a` instantiation from another module) is a build device kept from the `nrefs` recipe. The sweep for all three
bodies is in `offline.log`.

## One more address set, and a near miss (added 2026-12-19)

The program `addrs2`, built with 3 codegen units, gives `BTreeSet<[u8; 20]>::from_iter` over a 96-byte iterator, equal
to 0x5346790, 427 bytes, outside 9 operands (391 bytes equal). Unlike 0x451d490, the bulk build is inlined here: the
0xe8-byte leaf is allocated in the collect and `bulk_push` 0x4ca9730 is called directly. The sort is the registered
memcmp insertion sort 0x53e5830, called with two arguments, and `driftsort_main` through the GOT (slot value
0x36e2eb0). Its one caller, 0x56471b0, is listed by the owners table as `component:node-runtime` (rule `inventory`), and
the window is registered there with dependency `rust-alloc`. As in `nrefs`, #115 keeps `mov rax, rbx`, and the probe
gets it by a second caller from another module (`other::extra`).

Not matched: 0x5346420 (486 bytes, one caller 0x50fde50), the same collect over `rows.iter().map(|r| r.addr)` with
72-byte rows and the address at +0x28. The probe function `row_addrs_a` has the same length at 3 codegen units but
differs in the empty-input path: #115 stores both words of the empty set and jumps past the shared length store, the
probe stores one and jumps to `mov [rbx+0x10], rax` with `rax` zeroed (tail merging). The row layout is
`#[repr(C)]` in the probe, a layout device. The sweep rows for it are in `offline.log`; it is not registered.

## One (float, address) set (added 2026-12-22)

The program `pairb` links the library `pairl`, whose `pr_a` collects a 72-byte iterator into
`BTreeSet<(Fx, [u8; 20])>`. `Fx` (crate `fx`) wraps an `f64` and orders it by its IEEE 754 bit pattern with the sign
bit set for positive values and all bits inverted for negative ones, the key order the RE-001-i3929 stable-sorts
packet read from the insertion step 0x4363680. The collect equals 0x451f270, 307 bytes, outside 7 operands (279
bytes equal), at the profile's 16 codegen units. Its callees are bound by address: `Vec::from_iter` 0x3db2850,
the bulk build 0x3900110, `insert_tail` 0x4363680 (registered by RE-001-i3929), `driftsort_main` 0x36ea2c0 through
the GOT and `sdallocx`.

Observations: #115 inlines `insertion_sort_shift_left` into the collect and calls `insert_tail` with two
arguments, and its call-site table gives that call its own landing pad, separate from the `driftsort_main` call.
The one caller is 0x44dcd90, at 0x44dcf38; 0x44dcd90 is in turn called at 0x371320f, inside 0x37131a0, which the owners
table gives to `crate:rayon` by library location. So 0x44dcd90 is a closure run by a rayon job; no first-party owner is
proven for it. The window is registered as `foundation` with dependency `rust-alloc`, like the other unowned collects
here (`offline.log` holds the call lines).

Inferences, from scratch builds that are not part of this packet: with the collect in the program crate the insertion
sort stayed a call; with a struct `{ f: Fx, a: [u8; 20] }` instead of the tuple, ThinLTO imported `insert_tail`
into the collect's unit, proved it does not unwind and dropped its landing pad, two bytes short. The tuple's
comparison is larger before optimization, which is the likely reason the import does not happen. Names and the
tuple form are inferred; any type with the same layout and pre-LTO code size would do.

## Two more collects of the same unit (added 2026-12-22)

The same build of `pairl` gives two more collects that sit next to 0x451f270 in #115:

* `big_a`: `BTreeSet<u64>::from_iter` over a 144-byte iterator (copied in with `memcpy`), equal to 0x451e590, 335
  bytes, outside 7 operands (307 bytes equal). `Vec::from_iter` 0x3dc77c0 and the bulk build 0x39002f0 are calls,
  the insertion sort is inlined, `driftsort_main` 0x3703d70 is reached through the GOT. The owners table gives
  0x451e590 to `component:risk` (rule `callers-first-party`, one caller); it is registered there with dependency
  `rust-alloc`.
* `addr_map`: `BTreeSet<[u8; 20]>::from_iter` over `btree_set::Iter<[u8; 20]>` mapped by a closure, equal to
  0x451f060, 516 bytes, outside 12 operands (468 bytes equal). The vector is allocated at its exact length and
  filled by an out-of-line `extend_trusted` fold, which is 0x37bf830 in #115. That fold is NOT compared: in #115
  the closure looks each address up in an `L1Map`-shaped map of 88-byte values (both arms, the sorted row deque
  and the B-tree, are visible in it) and yields a 20-byte field of the value, or the address itself when it is
  missing. The probe's closure is `|a| *a`, a stand-in that gives the same collect body because the fold is a
  bound callee. The sort is the shared `[u8; 20]` insertion sort 0x436ebb0, the bulk push 0x3595c90 is called.
  The owners table has no owner for 0x451f060; it is registered as `foundation` with dependency `rust-alloc`.

## A copied address set (added 2026-12-22)

The program `acopy` is `addrs2` plus `copy_set`, `s.iter().copied().collect()` for a `BTreeSet<[u8; 20]>`, built with
5 codegen units. Its collect equals 0x451e1a0, 1,004 bytes, outside 14 operands (948 bytes equal): the vector is
allocated at the exact length and filled inline, sorted with the shared `[u8; 20]` insertion sort 0x436ebb0 (or
`driftsort_main` 0x36f6870 through the GOT) and built with the bulk push 0x3595c90. Two operands are panic
locations of `Option::unwrap` in `alloc/src/collections/btree/navigate.rs`, lines 534 and 161; `verify.py` now binds
such an operand by the length, line and column of the 24-byte location and by the path string its relative relocation
points to. #115 holds the virtual path `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/...`, as a toolchain
without the rust-src component writes it; `share-generics.sh` gives `acopy` the same with
`-Ztranslate-remapped-path-to-local-path=no`. The commit hash is the one `rustc +1.95.0 -Vv` reports. The three callers
0x2be62c4, 0x54b0c14 and 0x54bd234 lie in functions that the owners table gives to `component:exchange` (rule
`inlined-location`, a lead); the window is registered there with dependency `rust-alloc`.

Not matched: 0x5347470 (994 bytes), the same collect in the `addrs2` unit (two-argument insertion sort 0x53e5830, bulk
push 0x4ca9730). With a second caller in `addrs2` at 3 codegen units the probe has the same instructions in a different
block order; this scratch build is not part of the packet.

## Account deficits (added 2026-12-24)

`pairl::deficit_set` collects `L1Map<User, Vec<Deficit>>::into_iter().flat_map(|(_, v)| v)` into a
`BTreeSet<Deficit>`, where `Deficit` is `{ user: [u8; 20], asset: Option<u64>, amount: i64 }` with derived order and
`L1Map` is the two-arm map (`VecDeque<(K, V)>` or `BTreeMap<K, V>`) of `src/node115-risk-margin-table-serde`. In the
profile build of `pairb` (16 codegen units) two of its functions equal #115:

* `BTreeSet<Deficit>::from_iter` equals 0x451e9b0, 300 bytes, outside 8 operands (268 bytes equal): the 136-byte
  iterator is copied in with `memcpy`, `Vec::from_iter` is 0x3dad900, the insertion sort is inlined and calls
  `insert_tail` 0x4363500 (registered by another packet), `driftsort_main` 0x3701fd0 is reached through the GOT and the
  bulk build is 0x38ffff0.
* `Vec<Deficit>::from_iter` (the nested, non-trusted-length path) equals 0x3dad900, 858 bytes, outside 15 operands
  (798 bytes equal). `FlatMap::next` 0x3d66a60 and its drop glue 0x3d8d720 are calls bound by address.

Observations: the only caller of 0x451e9b0 is 0x4479c70, in the assets account selector 0x4479a20 (RE-004-account-selector-115).
It builds the 136-byte iterator from the return of 0x3c6df60, which is registered as the `L1Map<User, Vec<Deficit>>` deficit
scan: one owning map iterator (72 bytes) and two absent inner `vec::IntoIter`s. The comparator in 0x4363500 orders by
`memcmp` of the 20 bytes at +0x18, then the `Option<u64>` at +0/+8, then the signed word at +0x10. Both windows are
registered as `assets` with dependency `rust-alloc`.

Not matched: the probe's `FlatMap::next` is 1,306 bytes, and 0x3d66a60 is 886. That function is not part of this packet.
The names `Deficit`, `user`, `asset` and `amount` are inferred. Only the layout and the order of comparison are observed.

## Quote-token set (added 2026-12-24)

`pairl::token_set` collects `(lo..hi).filter_map(|spot| ...)` into a `BTreeSet<usize>`. The closure reads the quote
token `spot_infos[spot].tokens[1]` and keeps it when `is_other_quote` holds: not 0, not at most 0x56e while the chain byte
is 2, and a token name other than `USDT0`, read through `token_infos.get(quote).unwrap()`. The 32-row and 0x158-byte
token layouts and the rule come from RE-004-i3908-b2-asset-lookups (`spot_meta.rs`, `quote_rule.rs`). The collect equals
0x451eae0, 329 bytes, outside 6 operands (305 bytes equal). `Vec::from_iter` 0x3dc5dd0 and the bulk build 0x39003e0
are calls, the insertion sort is inlined and `driftsort_main` 0x36f9560 is reached through the GOT. #115 calls
0x451eae0 from six places, 0x2c52e5a, 0x2c58e60, 0x55c37aa, 0x55c3fca, 0x5b05a11 and 0x5b060d1. The owners table puts
the first in `component:assets`, and the window is registered there with dependency `rust-alloc`.

Not matched: 0x3dc5dd0, 332 bytes. In #115 it calls the find step 0x37c18f0 (`Range::try_fold` with the closure folded in,
registered by RE-004-i3908-b2) twice, out of line. The packet build inlines that step and its Vec collect is 686 bytes
(the sizes are in `offline.log`). Scratch builds, which are not part of the packet, found no setting that keeps the step out of line
with a 32-byte iterator. A codegen-unit sweep of the probe in a crate of its own inlined it at every count tried. A `map`
then `filter` chain did keep it out of line, but that iterator is 40 bytes and the bodies differ.

## What decided the shapes

* `driftsort_main::<Key>` is called through the GOT, `insertion_sort_shift_left` directly. The probe gets this by
  building the crate that defines and sorts `Key` with `-Zshare-generics=yes`, set by the cargo wrapper
  `share-generics.sh`. The collecting crate then reuses the `driftsort_main` of that crate and makes its own
  insertion sort.
* The insertion sort takes two arguments: the offset 1 and the empty comparator are folded in. That needs the sort and
  all eight collects in one codegen unit, with `Vec::from_iter` in another, since #115 calls it directly at eight
  addresses. The probe gets this partition with five codegen units for the `sets` crate; the `vecs!` functions are
  there only to give `Vec::from_iter` its own unit. Without them the collect is inlined.

## Limits

* `Key`, `Side` and every name are inferred from the compare code and the layout. Two types with the same layout and
  derived order compile to the same bytes.
* The build settings above reproduce the code. They are not shown to be the settings #115 was built with.
* The eight `Vec::from_iter` callees 0x5b9c710, 0x5b8d520, 0x5b85400, 0x5b73f30, 0x5b7d530, 0x5b96100, 0x5b73840 and
  0x5b77870, the bulk build 0x51d15f0 and `driftsort_main` 0x36ef540 are bound by address, not compared here.

## Check

`python3 verify.py` compares the committed compiler output with #115. `--build` compiles both programs twice first
with rustc 1.95.0, opt-level 3, overflow checks and thin LTO; the wrapper flag needs `RUSTC_BOOTSTRAP=1`, which
`verify.py` sets. Output with the rejected corruptions: `offline.log`.
## Attribution update (2026-12-17, issue #3924)

The nine `sets` windows (eight `BTreeSet<Key>::from_iter` and the insertion sort, 2,579 bytes) are std generics, so they are now
registered as `foundation` with dependency `rust-alloc` (the collects) and `rust-core` (the sort), like the other sysroot
monomorphs in the registry, and no longer as first-party `action-dispatch` code. `functions.py` carries the tags,
`records.json` was rewritten by `report()` from the unchanged `bodies.bin`, and the match results are unchanged. Evidence:
[RE-010-node115-action-dispatch-owner-corrections](../RE-010-node115-action-dispatch-owner-corrections/README.md).
The two address sets keep their owners here; they are std generics too and are left to their lanes.
