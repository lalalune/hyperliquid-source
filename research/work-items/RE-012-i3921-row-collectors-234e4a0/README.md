RE-012 / 3921: row collectors 0x234e4a0, 0x236be20 and 0x2380f50 (relocation-qualified matches)
===============================================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: MATCH (relocation-qualified) for three complete FDEs, 1,012 B: 927 raw-equal bytes, 88 relocation bytes, 0 other
  differences. Registered in research/byte-windows/info-api-3921-dec24.json, component info-api. Types are layout
  stand-ins, so this is a codegen match of the collectors, not a recovery of the type names. The exception tables are
  not compared. No gate change.

| FDE | Bytes | Raw-equal | Rows | Values | Builder | Direct callers |
| --- | ---: | ---: | --- | --- | --- | --- |
| 0x234e4a0..0x234e5ed | 333 | 302 | 0x40 | 0x158 | 0x2cfa630 | 0x297ada8 |
| 0x236be20..0x236bf53 | 307 | 276 | 0x40 | 0x110 | 0x2cfa800 | 0x2a35f5c, 0x2a360aa |
| 0x2380f50..0x23810c4 | 372 | 349 | 0x510 | 0x38 | 0x2b80e80 | 0x2a39361, 0x2a39831 |

Observed (static disassembly of node 115)
-----------------------------------------

- Each is Vec::from_iter of a mapped slice iterator passed by pointer: row begin and end, then the captures. The count is
  the byte length divided by the row stride, the buffer comes from _rjem_malloc, the length is stored once at the end,
  and an unwind from the builder stores the current length and drops the Vec (0x2313690, 0x2313980, 0x2313630). A second
  panic there reaches panic_in_cleanup, so the value drops may unwind.
- 0x234e4a0 passes (out, row, +0x10, +0x18) to the row builder of RE-012-i3921-user-rows-query-297acc0, whose reader
  0x297acc0 is the only caller. 0x236be20 passes (out, row, +0x10).
- 0x2380f50 passes (out, +0x10, copy of the 20 bytes at the +0x18 pointer, the row's u64 at +0x50, +0x20).

What closed them
----------------

- RE-012-i3921-user-rows-query-297acc0 left the first two open: the node joins malloc's result and the dangling pointer
  as a pointer, the models as an i64 (ptrtoint after malloc), and an IR edit of that phi alone gave the node's code.
- The source of the difference is the codegen unit around the collector. RawVecInner::with_capacity_in takes the element
  alignment as an argument. When every caller in the unit has alignment 8, the phi's dangling input is the constant 8 and
  the phi stays an integer. When the unit also allocates vectors of other alignments (module mixed in each model), the
  phi before codegen is `ptr [ inttoptr (i64 8), malloc ]`, as in the edited IR. The explanation of the LLVM step
  (argument propagation before the integer-phi fold) is inferred; the effect is measured:
  the same models without that module differ from the node in at least 21 (0x2380f50), 6 (0x236be20) and 13 (0x234e4a0)
  normalized instruction lines at 1, 2, 4 and 16 codegen units, and in 0 with it at two units.
- The collector must also be called from another unit (module far); otherwise it is private to its unit and does not
  return the output pointer in rax (seen on 0x2380f50).
- 0x2380f50: the closure uses the state capture first and copies the user inside the argument list. With the copy made
  in a statement before the call the two captures swap places.

Inferred
--------

- Field contents, the tree that makes the value drops unwind, the builder bodies and all names are stand-ins.
- Module mixed stands for whatever else shares the node's codegen unit; its three vectors are not observed there.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-row-collectors-234e4a0/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_row_collectors_234e4a0_115.py
```
