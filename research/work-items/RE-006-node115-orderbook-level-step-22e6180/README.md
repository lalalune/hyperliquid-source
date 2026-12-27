# RE-006 #3915: take the next user level and record the own orders, 0x22e6180

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`.

Question: which source gives the complete FDE [0x22e6180,0x22e638f), the step the paired spot order scan 0x22e8390 calls twice?

Result: **527 bytes, 509 raw equal, 507 of 507 outside 5 relocation fields.** The sibling 0x57cba00 (530 bytes,
[RE-006-node115-orderbook-ws-thinlto](../RE-006-node115-orderbook-ws-thinlto/)) runs the same steps and also returns the
pointer to its result.

## Observations

* Input: a peekable walk over the levels of one book side (iterator in 0x68 bytes, held item at +0x68), an asset index and a
  list of 16-byte rows. A held item is taken first; otherwise the level map gives the next level (ring rows of 0x88 bytes, or
  a B-tree) and 0x23ff510 builds the 0x30-byte view of that level for one user.
* Every order id of the view is appended to the list as `(asset, order id)`; then the view is returned unchanged.
* The result pointer is not returned in `rax`, so the compiler knew all callers of this copy.

## What decided the match

* A private function whose callers are in its own module: the return of the result pointer then disappears.
* The view is written back with its three words of sums first and its vector last. That order comes from rebuilding the view
  from two parts, `LevelView { sum: v.sum, own: v.own }`; with five flat fields the same bytes are stored in another order.
* Four codegen units for the book crate, so that the view builder is in another unit and stays a call (32 and 256 give the
  same body). This is a build device, not a claim about the node.

Inferred: all names, and that the three sums are one nested record.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. The view builder 0x23ff510 is equal outside its own fields. Open differences, both library functions registered from
other packets: `Iter::next` of the B-tree (node 548 bytes) comes out with 516 bytes here, with the same steps and three blocks
placed differently, and `RawVec::grow_one` (node 100 bytes) calls the growth here that the node has inlined.
The deallocation and the unwinder are external symbols of the harness and are bound by name.

`harness/book/src/own_scan.rs` also holds a stand-in for the caller 0x22e8390, which is not compared.

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-level-step-22e6180
sh $d/build.sh work/level-step
python3 -B $d/verify.py --objects work/level-step
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_orderbook_level_step_22e6180_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run. No gate changes.
