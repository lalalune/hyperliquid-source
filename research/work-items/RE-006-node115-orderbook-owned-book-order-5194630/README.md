# RE-006 #3915: MessagePack writer of a resting book order, second copy, 0x5194630

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`.
Addresses are ELF virtual addresses, ends are exclusive.

Question: does the complete FDE [0x5194630,0x5194ce2) come from the same source as the writer 0x4499aa0
([RE-002-node115-state-rmp-book-orders](../RE-002-node115-state-rmp-book-orders/))?

Result: **yes. 1,714 bytes, 1,625 raw equal, 1,598 of 1,598 outside 29 relocation fields.** The record type is unchanged.
Only the compilation context differs.

## Observations

* The writer goes into an rmp-serde serializer that owns its `Vec<u8>` and writes the keys p, n, i, r, O, P, u, t, c, o. It
  reads the same offsets as 0x4499aa0. Callers: 0x591dd40 and 0x591df70, two bodies of 552 bytes.
* Against 0x4499aa0 it differs in three places: the time in force `t` is written inline (null for value 5, else 0x5192420),
  the address `u` goes through the out-of-line newtype writer 0x52f15d0, and `P`, `c` and `o` go through field writers of
  their own (0x520c580, 0x520c9e0, 0x520cc50), each called from here only.

## What decided the match

The harness is that of RE-002-node115-state-rmp-book-orders with other parts switched on (the list is in `build.sh`), 16 codegen
units and one more record, `Prioritized` in `src/book.rs`. rustc-hash is 2.1.3 instead of 2.1.1; it does not reach this function.

* 0x520c580 has one caller in the node but was not inlined there. LLVM inlines a private function with a single caller, so the
  module had a second use when the inliner ran. `Prioritized` stands for it: it starts with the same six keys. Without it the
  field writer is inlined and the body has 1,855 bytes. Which record the node has there is not known.
* The writer of the spot order must not be in the same unit: then `t` has two uses and stays out of line too (1,454 bytes).

The parts that are switched on are build context, not a claim about the node's modules. They were found by a search and not
reduced.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. Twenty-eight of the 29 agree: every callee body is equal outside its own fields, the text `Address` is equal.
**One is bound by address only:** 0x520c9e0, the field writer of `c`. It has 167 bytes in the node and calls the record writer;
in the build that writer is inlined into it (2,118 bytes).

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-owned-book-order-5194630
sh $d/build.sh work/owned-book-order
python3 -B $d/verify.py --objects work/owned-book-order/x86_64-unknown-linux-gnu/release/deps
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_orderbook_owned_book_order_5194630_115.py
```

Needs rustc 1.95.0, the locked crates in the cargo cache and pyelftools. No node code is run. No gate changes.
