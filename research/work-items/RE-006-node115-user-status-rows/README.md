# Node 115: rows for one user from orders in status 10 (ring-or-tree order map)

Two functions of node 115, 0x233c470 and 0x5b6d440 (437 bytes each), are rebuilt
from the source in `harness/` with rustc 1.95.0 (ThinLTO, overflow checks, 32
codegen units). Both bodies have the extent of their functions in the node and no
differing byte outside relocation fields; 859 of 874 bytes are equal as they stand.

## What the bodies show

- They are `Vec::extend` (the `extend_desugared` loop) over a map iterator with two
  forms: tag 2 is a ring of pairs walked as two slices with 0xe0-byte pairs (an
  8-byte id, then the value); any other tag is a B-tree iterator advanced by the
  call at +0x93 (0x2389d20 and 0x513dd30, 537 bytes each).
- A pair is kept when a 32-bit status equals 10. The status is read at value+0x48,
  or at value+0x50 when the first word of the value is 2.
- Each kept pair appends a 32-byte row: 20 bytes copied from a captured user
  reference, then the id at +0x18. Growth goes through `reserve` with one more
  element, as the filter gives no lower bound.
- The source that gives these bytes uses `filter_map` with `(status == 10).then(..)`.

## What is not established

- The value type is a stand-in (a tag, then words) that only places the status;
  the real enum and its meaning of status 10 are not known. `Row`, `Value` and
  `user_rows` are our names. The B-tree step is not reproduced here.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
