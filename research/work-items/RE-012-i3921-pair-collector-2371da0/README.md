RE-012 / 3921: filter_map collector 0x2371da0 (relocation-qualified match)
==========================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: MATCH (relocation-qualified) for the complete FDE 0x2371da0..0x237204c (684 B): 622 raw-equal bytes, 64
  relocation bytes, 0 other differences. Registered in research/byte-windows/info-api-3921-dec24.json, component info-api.
  Types are layout stand-ins; the exception table is not compared. No gate change.

Observed (static disassembly of node 115)
-----------------------------------------

- The only direct caller is 0x2b91e03 in the reply builder 0x2b91db0 (RE-015-node115-info-api-collect-builder), which
  passes the iterator by pointer: row begin and end, then two captured pointers.
- Rows are 0xa0 bytes. Each step advances the stored begin and calls 0x2c80a40 with (out, reference to the closure
  reference, row + 0x98, row). A first word of i64::MIN in the 0xa0-byte result means None and the loop goes on.
- The first value allocates 0x280 bytes (four rows, so the lower size hint is not used); later ones grow through 0x231e050
  with additional 1, alignment 8 and size 0xa0. On unwind the value in hand is dropped by 0x22fe8a0 and the Vec by
  0x2301fb0. 0x22fe8a0 is also the row drop of the first Vec in the reply destructor 0x29f09e0.

Inferred (model, harness/pairs.rs)
----------------------------------

- This is Vec::from_iter of a filter_map whose source yields (key, value) references itself. A slice iterator with a
  separate map adapter gives the same instructions, but its closure state holds one more pointer (frame 0x1a8, not 0x198).
- The key at +0x98 as a u64, the two captures, the field contents and all names are stand-ins.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-pair-collector-2371da0/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_pair_collector_2371da0_115.py
```
