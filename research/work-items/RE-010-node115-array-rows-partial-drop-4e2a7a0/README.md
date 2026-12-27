# RE-010 #3919: unconsumed rows of a two-row array, 0x4e2a7a0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`,
dependency `rust-core`.

Question: which source gives the complete FDE [0x4e2a7a0,0x4e2aa74)?

Result: **724 bytes, 691 raw equal, all bytes outside 9 relocation fields equal.** The compiled function is
`<[MaybeUninit<(u64, Map)>; 2] as PartialDrop>::partial_drop` of core 1.95.0, the drop of what is left in an array iterator.

## Observations

* Arguments are the start of the two rows and the range of rows that are still alive. A row has 40 bytes: a word and a map.
* The map is a ring of (20-byte key, vector) entries of 48 bytes or a B-tree with the same entries. The vectors have elements of 16
  bytes with alignment 8. All vectors are freed, then the ring; the tree goes through 0x51dcf80 (`IntoIter::dying_next`).
* If the drop of a row unwinds, the remaining rows are dropped by 0x4e4feb0.
* The callers are 0x5551d00 and 0x5552cc0 (4,020 bytes each), three calls each. One of these
  calls passes the constant range 1..2, the second row after the first one was taken.

## Why it is a foundation window

The function list of `exchange` names this address because of its callers. The body is a library function of core: nothing
in it depends on first-party code except the row type.

## Inferences

* Names are ours. The two maps by value in one array, worked through in one loop, are modelled after the two callers; what the callers
  do with a row is a stand-in.

## What the match depends on

The crate of the function has 5 codegen units (a non-default setting, given in the row); with 7 units the body is the same. With
2, 3, 4, 6, 8 or more units the function is inlined into its caller or takes the tree walk in (708 to 1,446 bytes). Nothing is claimed about
the unit count of the node.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. `sdallocx` and `_Unwind_Resume` are imports of the build. The two fields for
0x51dcf80 reach `BTreeMap` `IntoIter::dying_next` with the same node sizes (0x1f0 and 0x250 bytes) on both sides, but the copies differ
(938 bytes in the node, 922 in this build), so these fields rest on the function and the sizes and not on an equal body.

## Reproduce

```sh
d=research/work-items/RE-010-node115-array-rows-partial-drop-4e2a7a0
sh $d/build.sh work/array-rows-partial-drop
python3 -B $d/verify.py --objects work/array-rows-partial-drop
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_array_rows_partial_drop_4e2a7a0_115.py
```

Needs rustc 1.95.0 and pyelftools. The allocator crate declares the jemalloc calls and is never linked. No node code is run. No
gate changes.
