# Node 115: Chain::fold of a (u64, String) row collect with one optional element

One function of node 115 (316 bytes) is rebuilt from the source in harness/ with rustc 1.95.0 (ThinLTO,
overflow checks, 16 codegen units, jemalloc global allocator). The body has the extent of the function in the
node and no differing byte outside relocation fields; 304 bytes are equal as they stand. It is newly
registered. It is a standard-library generic (Chain::fold with the inlined Map and vec::IntoIter folds), so it
carries the rust-core dependency tag. The component is exchange: its only caller is Vec::from_iter 0x2345e90
(701 B), whose only caller is 0x2c5be90 (3,658 B, exchange lead in RE-001 owners.tsv). The part list label
(ExClone43 clone) was a nearest-neighbour label, not this function.

| Function | Size | Address |
| --- | ---: | --- |
| Chain<Map<vec::IntoIter<(u64, String)>, _>, option::IntoIter<Elem>>::fold (extend_trusted push) | 316 | 0x2b7f3a0 |

## What the body shows

- Observed: when the first half is present (IntoIter buffer at +0x28 not null) it walks 32-byte rows
  (u64 at +0, String at +8) and writes 40-byte elements (row u64; 0; String), then stores the cursor and calls
  the IntoIter drop 0x2829160 (registered, rust-alloc). The second half is an Option<Elem> at +0 whose niche is
  the String capacity at +0x10 (pushed unless below 0x8000000000000002). The length goes back through the guard.
- Observed: the cleanup pad stores the length and frees the second half String (sdallocx through its GOT
  slot) unless it is None, spent or empty, then _Unwind_Resume.

## Inferences and stand-ins

- The zero word at +8 is a field the map closure sets to 0; its meaning is not known (u64 here).
- The element keeps the String last; with repr(Rust) rustc 1.95 puts it first, so the harness uses repr(C).
  The node type may get that order another way (for example a nested struct); not established.
- All names are stand-ins. Vec::from_iter 0x2345e90 does not match in this build (register allocation and
  branch layout differ; it is on the rust-alloc lists) and is not claimed.
- Object-file comparison with masked relocation fields, no linked image, nothing executed. No gate changes.

## Reproduce

    python3 verify.py --self-test             # committed body and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

offline.log is the raw output of the second command.
