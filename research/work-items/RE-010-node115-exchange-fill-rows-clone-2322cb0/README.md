# RE-010 #3919: copy of a vector of fill rows, 0x2322cb0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`,
dependency `rust-alloc`.

Question: which source gives the complete FDE [0x2322cb0,0x2322f7c)?

Result: **716 bytes, 686 raw equal, all 684 bytes outside 8 relocation fields equal.** The compiled function is `<Vec<Trade> as Clone>::clone`.

## Observations

* A row has 648 bytes. The fields are read and written in the order: word, one-byte flag, three words, two participant rows of 296 bytes, a word, 12 bytes copied as one value. The participant rows are the ones of
  [RE-005-node115-order-row-pairs](../RE-005-node115-order-row-pairs/README.md) (0x296cfa0 copies one of them).
* The function takes the pointer and the length of the vector as two arguments and has no overflow test on the byte length.
* The two direct callers are in 0x22f09c0 and 0x22f14e0 (2,837 bytes each).

## Inferences

* All names are ours, including the meaning of the words of the row.
* The clone of the row is not an inline function: with a derived clone, compiled into the crate of the callers, the length of the vector clone is
  another one. A clone that is written out in the crate of the rows and imported by ThinLTO gives the node's bytes.

## What the match depends on

* The crate of the callers has 1 codegen unit, so that both callers and the clone stand in one unit. LLVM then passes pointer and length
  in place of the reference.
* The crate of the rows has 2 codegen units. `weight.rs` holds an unused function whose only purpose is its size: it takes one unit
  for `core::iter::adapters::map`, and the drop functions of the rows share the other one. Without it the drop glue of the array guard is
  not known to be free of unwinding, the clone gets one more landing pad and has 723 bytes.

Unit counts and weight are devices of this build and no claim about the node. The callers in `events` are stand-ins.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the results. Three
callees are the same functions by role and type, but their bodies in this build are **not** equal to the node's, so these fields rest
on the call position, the arguments and the row type:

| Node | Role | Node bytes | Build bytes |
| --- | --- | ---: | ---: |
| 0x296cfa0 | copy of one participant row (`next_unchecked` of the cloned slice iterator) | 1,054 | 1,020 |
| 0x2301ab0 | drop glue of the array guard of the participant rows | 110 | 105 |
| 0x23000a0 | drop glue of the vector of rows (the build inlines the drop of a row) | 101 | 247 |

The allocator call, `memcpy` and `_Unwind_Resume` are imports of the build.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-fill-rows-clone-2322cb0
sh $d/build.sh work/exchange-fill-rows-clone
python3 -B $d/verify.py --objects work/exchange-fill-rows-clone
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_fill_rows_clone_2322cb0_115.py
```

Needs rustc 1.95.0 and pyelftools. The allocator crate declares the jemalloc calls and is never linked. No node code is run. No
gate changes.
