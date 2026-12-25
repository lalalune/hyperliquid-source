# Node 115: order lookup by oid for a user (two identical instances)

Two functions of node 115 (806 bytes each, byte-identical to each other) are
rebuilt from the source in harness/ with rustc 1.95.0 (ThinLTO, overflow
checks, 32 codegen units, jemalloc global allocator, indexmap 2.7.1 and
rustc-hash 2.1.0 from the vendored copies). Both bodies have the extent of
the function in the node and no differing byte outside relocation fields;
785 bytes of each are equal as they stand.

| Function | Size | Address | Caller |
| --- | ---: | --- | --- |
| find::order_ref | 806 | 0x23dd660 | 0x23e6ce0 (two calls) |
| find::order_ref | 806 | 0x23dd990 | 0x23e6740 (two calls) |

## What the body shows

- Observed: fn(book, user: &[u8; 20], oid: u64) -> Option<(&Order, Kind)>,
  returned as (rax = pointer, dl = 0 resting, 1 waiting, 2 None).
- Observed: first an IndexMap<u64, usize> with the Fx hasher at book+0
  (empty and single-entry fast paths inline, the hashed path calls
  get_index_of 0x26f5c10, an out-of-range index panics). A hit indexes the
  slab at book+0x80 (0x110-byte entries, dword 2 at +0 = vacant; out of
  range or vacant = None) and compares the 20-byte owner at +0xf8 with the
  user: equal gives (entry+0x20, resting), else None.
- Observed: on a miss, the user is looked up in the ordered map at
  book+0xe8 (deque branch: binary search 0x24c6ea0 over 0x70-byte rows;
  tree branch: inline B-tree search with memcmp of 20-byte keys, 0x58-byte
  values), then the oid in the map at +0x20 of that 0x58-byte value (deque
  branch: binary search 0x24c68e0 over 0xe0-byte rows; tree branch: inline
  search, 0xd8-byte values).
- Observed: the 0xd8-byte value is an enum whose dword at +0 is 2 for one
  variant (order at +8) and a niche value otherwise (order at +0); both arms
  return the same order reference.
- Inferred from the bytes: the FxHasher finish rotates by 20, which is
  rustc-hash 2.1.0 (2.1.1 rotates by 26). rustc 1.95 chooses the niche
  layout only when the variant holding the order at +0 is larger than the
  other one; with equal variants it picks the tagged layout (order at +8 in
  both arms, 810-byte body).
- Observed: the three callees are built by this harness with no differing
  byte outside relocation fields (verify.py records callee_equal); they are
  already registered by other packets and are not credited here.

## What is not established

- Field names, the order body, the user state and padding fields are
  stand-ins sized from the offsets above; Order is repr(C) to keep its
  4-byte niche field at +0. The company functions in main.rs exist only to
  keep the generic searches out of line, as in the node (each has more than
  50 callers there). All names are ours.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             (committed bodies and 7 controls)
    python3 verify.py --rebuild --self-test   (also rebuilds the harness)

offline.log is the raw output of the second command.
