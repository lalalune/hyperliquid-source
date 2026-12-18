# RE-001 #3917: ten BTreeSet collects and an insertion sort

Component `bridge` worker packet for issue #3917. The eight `Key` collects and their sort are called from
`action-dispatch` code, the collect-selection callers at 0x50fa0d0, 0x50fae20 and six more, so those windows are
attributed there; the two address sets below have other callers. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Eleven complete #115 FDEs, 3,429 bytes, match two probe programs outside 77 bound operands. In the first program,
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
