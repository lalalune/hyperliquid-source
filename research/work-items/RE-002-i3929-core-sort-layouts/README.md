# RE-002: node 115 stable and unstable slice sorts over recovered row layouts

Issue 3929. Linux x86-64 hl-node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component tag `foundation`, dependency `rust-core` (generic `core::slice::sort` code). Static analysis only.

## Question

Which element layouts and orderings make rustc 1.95.0 emit the `core::slice::sort` functions of 115 that no registered
window covers?

## Result

52 complete `.eh_frame` functions, 69,680 bytes, equal compiled bodies in every byte outside relocation fields. Every
relocation field of these functions resolves to the function, import or constant that the compiled code names. 68,124
bytes are equal in the compiled bodies as they are; after the verified operands are placed (see Method) all 69,680 are.
The raw output is in `offline.log`.

Row layouts, read from the comparison code of 115 and confirmed by the match:

| Row bytes | Key (offset in the row) | Order |
| ---: | --- | --- |
| 0x10 | pair of references; the second points to `(i32, u32, u32)` | ascending |
| 0x20 | enum byte with a `bool` in its second variant, at 0 | descending |
| 0x20 | `(u64, [u8; 20])` at 0 | descending |
| 0x20 | `f64` by its encoding, then `Option<[u8; 20]>` (only the small sort is accepted) | ascending |
| 0x38 | `u64` at 0x28 | ascending |
| 0x3e | `[u8; 20]` at 0 | ascending |
| 0x40 | `(i32, u32, u32)` at 0x30 | ascending |
| 0x70 | `[u8; 32]`, `u64`, `u64` at 0 | ascending |
| 0xa8 | `u64` at 0x48 | ascending |
| 0xa8 | `u64` at 0x78, then `u64` at 0x70 | ascending |
| 0xb8 | `[u8; 32]` at 0, unstable sort; the word at 0x20 is a tag with spare values | ascending |
| 0xe0 | `u64` at 0xd0 | ascending |
| 0x268 | enum byte at 0: ten unit variants nested in two further enums | ascending |

The harness also reproduces the small sort 0x54011a0 of the `(u64, [u8; 20])` row, which is already registered by the
consensus packets and is not counted here. The `f64` and `(u64, [u8; 20])` keys are the ones already recovered in
[RE-008 proposer pivots](../RE-008-node115-consensus-high-proposer-pivots/README.md).

Eight `insertion_sort_shift_left` functions that the harness also reproduces belong to the separate insertion-sort
packet, so `exclude_starts` in `packet.json` leaves them out: 0x26cfb30, 0x26d0610, 0x26d1ec0, 0x26d2390, 0x26d3ac0,
0x26d3cc0, 0x26d3f40 and 0x53ed400.

## Method

`harness/common/sorts.rs` sorts one `Vec` per layout. Eight library crates compile that file with 1, 2, 3, 4, 5 or 16
codegen units; those with a `b12` or `b16` suffix also sort 12 or 16 plain types. rustc then puts `median3_rec` into the
codegen unit of the stable `quicksort`, which removes an unused argument, as in 115. The arrangement comes from
[RE-002 sysroot residual census](../RE-002-node115-sysroot-residual-census/README.md).

`layout_match.py` compares the functions of the final ThinLTO objects with all unregistered functions of the same
length. Its header lists the checks on relocation fields. Verified fields are placed as S + A - P. S is the address of
the 115 function or slot that the field was matched with, so the placement uses addresses found in 115. It is not the
output of a linker.

## Rejected

Two functions match outside relocation fields but call something that differs from the harness callee: 0x4e7e930 and
0x4e9c940. They are not registered.

## Limits

- The row types are stand-ins. A match fixes size, key offset and order, not the original type or its other fields.
- Windows do not include exception tables (`.gcc_except_table`).
- For a callee that is a non-generic library function, the body and one consistent address are checked, not its own calls.
- Callers were not followed, so the packet does not say which component requests each sort. It closes no gate.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i3929-core-sort-layouts/layout_match.py research/work-items/RE-002-i3929-core-sort-layouts --build --match
python3 -m unittest tests.test_core_layout_packets_115
```

The build needs Rust 1.95.0, `rustfilt` and `tikv-jemallocator` 0.6.0. The test needs only the committed files and 115.
