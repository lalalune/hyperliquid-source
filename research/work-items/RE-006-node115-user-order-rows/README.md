# Node 115: rows of one user resting orders (Vec::extend over a lookup walk)

One function of node 115 (281 bytes) is rebuilt from the source in
`harness/` with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units,
jemalloc global allocator, indexmap 2.7.1 and rustc-hash 2.1.1 from the
vendored copies). The body has the extent of the function in the node and
no differing byte outside relocation fields; 271 bytes are equal as they
stand.

| Function | Size | Address |
| --- | ---: | --- |
| `Vec<Row>::extend_desugared` | 281 | 0x233c1b0 |

## What the body shows

- Observed: the iterator is passed by pointer and not dropped here; the
  caller 0x2c3f5e0 drops it after the call (dying_next 0x2444c50 again), so
  the source extends from a borrowed iterator (`by_ref`).
- Observed: each step takes the next id from a consuming B-tree set walk
  (0x2444c50, keys at +8 of the leaf), calls the lookup closure 0x2427350
  through `&mut F` with the id and, on a hit, pushes a 0x28-byte row:
  order +0xb0, item +0x110, order +0xe0, order +0xf0, order byte +0xd2.
  The item pointer is the map closure capture at +0x68 of the iterator; the
  lookup closure state (book, user address) is at +0x48.
- Observed in the caller: the iterator comes from 0x23e0a30 (601 bytes,
  `None` = tag 2) and the item is the 0x120-byte element of the loop at
  0x2c4092d.
- Observed in 0x2427350: an IndexMap<u64, usize> with the Fx hasher (single
  entry fast path), a slab of 0x110-byte orders (tag 2 = vacant) and a
  20-byte user compare at +0xf8. With a std HashMap the lookup is inlined and
  the body is 545 bytes.
- Inferred from the bytes: the row declares its byte field first (rustc
  places it last) and the literal names the fields in the order item value,
  byte, +0xe0, +0xb0, +0xf0; other orders change the register choice.

## What is not established

- The producer, the closure body and the per-user map are stand-ins (the
  harness clones a set); 0x2427350 and 0x2444c50 are not reproduced here.
  All names are ours.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed body and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
