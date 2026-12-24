# RE-001 / #3906: foundation lower half, wave 3

Two TWAP market sweeps of node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), `0x2d31e50` and `0x2d324a0`,
1,608 bytes each. The rebuilt function has the size of both whole FDEs and equals them in every byte
outside 13 operands (1,560 bytes agree raw in each).

The source is that of the 1,594-byte siblings in `RE-006-i3915-twap-sweep`, unchanged. The 14-byte
difference comes from grouping. When the ring search is compiled in the sweep's codegen unit, LLVM
sees that it does not keep its argument and passes the popped entry's user directly instead of a copy.
`harness/case/lib.rs` therefore adds three other users of the same lookups (not claimed) and uses 6
codegen units; 8 units give the same body, 2 to 5 do not. This does not establish the original modules.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME` and no
  dependencies outside this repository. Nothing is executed or linked.
- 8 of 13 operands in each body are proven: same import, the registered allocator entry, or a compiled
  callee equal to the node's destination outside its own operands.
- 5 are not, and `offline.log` marks them: the row collector (`+301`), both calls of `finish` (`+444`,
  `+1286`), `BinaryHeap::pop` (`+599`) and `RawVec::grow_one` (`+1340`). Their destinations are already
  registered with matching descriptions, but this harness compiles other bodies for them. `finish` is
  a projection here and much shorter than the node's.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

The two functions differ in their collector and `finish` callees. The sibling packet ties one such
pair to halts and one to quote-off markets; these two are not assigned to either here.
Names are inferred. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
