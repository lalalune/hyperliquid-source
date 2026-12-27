# RE-010 #3919: child rows of an order, 0x27039f0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x27039f0,0x2703d92)?

Result: **930 bytes, 898 raw equal, all bytes outside 8 relocation fields equal.** The compiled function is
`<vec::IntoIter<Order> as Iterator>::fold`, the loop of `children.into_iter().map(|order| render(..)).collect()`.

## Observations

* Each 72-byte order becomes the first part of a 200-byte argument record. An empty vector follows (the children of a child),
  then an optional route, the metadata pointer, an order number, a time and the 20-byte user.
* The route is cloned for each order: 20 bytes and one word, then a vector of 32-byte entries with alignment 8.
* 0x23da5f0 takes the record and returns a 168-byte row, which goes to the end of the result vector.
* If the renderer or the clone unwinds, the length of the result vector is stored first and then the input buffer is freed. The input
  orders have no drop glue.
* The fold is called once, from the `Vec::from_iter` body 0x231d060 (matched in
  [RE-001-node115-exchange-batch-collectors](../RE-001-node115-exchange-batch-collectors/)), and that one is called once, from
  0x23dadd5 inside the 2,524-byte renderer 0x23da5f0. So the renderer calls itself for the children. Its other callers are
  0x23e92a6, 0x23e98c8 and 0x241574e.

This is the same source shape as the two orderbook copies in
[RE-002-node115-render-children-fold](../RE-002-node115-render-children-fold/) (971 bytes each).

## Inferences

* Names are ours; sizes, offsets and the order of the stores are observed. The rest of the renderer is a stand-in.
* The harness has two renderers, so the build holds two folds with equal bytes; the first one is compared.

## What the match depends on

The crate of the function has 2 codegen units (a non-default setting, given in the row), and four small folds over other
vectors share the unit of `vec::IntoIter`. With 3 or 6 units the fold has 971 bytes; with 2 units and
without the small folds it is inlined into its `from_iter`, which then has 1,198 bytes. Nothing
is claimed about the unit count of the node.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. The renderer is a stand-in. The allocator calls, `memcpy` and `_Unwind_Resume` are imports of the build.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-child-rows-fold-27039f0
sh $d/build.sh work/child-rows-fold
python3 -B $d/verify.py --objects work/child-rows-fold
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_child_rows_fold_27039f0_115.py
```

Needs rustc 1.95.0 and pyelftools. The allocator crate declares the jemalloc calls and is never linked. No node code is run. No
gate changes.
