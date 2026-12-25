# Node 115: order lookup closure of a user's order walk (0x2427350)

One function of node 115 (276 bytes) is rebuilt from the source in
harness/ with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units,
jemalloc global allocator, indexmap 2.7.1 and rustc-hash 2.1.0 from the
vendored copies). The body has the extent of the .eh_frame FDE in the node
and no differing byte outside its 3 relocation fields; 265 bytes are equal
as they stand. The harness is the one of
[RE-006-node115-user-order-rows](../RE-006-node115-user-order-rows/README.md)
with the closure and the Fx hasher version changed. That packet's extend
(0x233c1b0) also compiles to the same bytes from this source, but it stays
registered there and is not counted again here.

| Function | Size | Address | Raw-equal |
| --- | ---: | --- | ---: |
| <&mut F as FnMut>::call_mut, filter_map closure of Book::user_orders | 276 | 0x2427350 | 265 |

Component: orderbook. Its only caller is 0x233c1b0 (call at 0x233c206),
the orderbook window node115-re006-urows-233c1b0. The assets part list
allocated it by address, and owners.tsv names crate:indexmap as a lead from
the inlined bounds-check location; the closure itself is first-party book code.

## What the body shows

- Observed: the argument is &mut &mut F; F holds the book pointer and a
  20-byte user by value. The user is copied to the stack at entry, before the
  id lookup.
- Observed: the id is hashed as id * 0xf1357aea2e62a9c5 rotated left by 20
  (rol 0x14 at 0x24273b3). rustc-hash 2.1.0 rotates by 20 and 2.1.1 by 26
  (grep in offline.log), so this map uses 2.1.0. The one-entry fast path of
  indexmap get_index_of is inlined; other sizes call 0x26f5c10, which this
  build also reproduces (already registered as
  node115-w4-thinlto-vendored-crates-26f5c10).
- Observed: the index is checked against the slab length at +0x90 (no
  panic), the slab element is 0x110 bytes with tag 2 = vacant, and the user
  at +0xf8 (16 + 4 bytes) is compared with the copy.
- Inferred from the bytes: the early copy comes from passing the user by value
  to a helper (Book::user_order(oid, user: User)). Scratch builds where the
  closure compares with its captured user directly (248 bytes) or uses
  Option::filter with a move closure (244 bytes) did not match; they are not
  in the log.

## Not established

- The names, the order padding, the set producer (it clones a set here), the
  per-user map and State::size are stand-ins.
- split in harness/src/lib.rs is an attempt at 0x2427bc0 (297 bytes), the
  filter predicate of a Vec<u64> collected from two chained id slices (caller
  0x2346ea0) that keeps ids whose order side agrees with the sign of the
  user's position (0x44895f0, RE-007-node115-position-queries) and pushes the
  others to a second vector. It has the same size but 37 bytes differ outside
  relocation fields (offline.log; the side byte is loaded before the asset
  argument instead of after the user copy). It is not registered or claimed.
- Object-file comparison with masked relocation fields; nothing linked or
  executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test                  # committed body and 7 controls
    python3 verify.py --rebuild --self-test --near # also rebuilds the harness

offline.log is the raw output of the second command and of the grep.
