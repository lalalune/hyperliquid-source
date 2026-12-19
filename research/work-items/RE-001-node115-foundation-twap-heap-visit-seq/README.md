RE-001 #115: the TwapTracker running_heap reader over a byte string
===================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**3 new windows, 1,533 bytes (3 x 511). Every byte outside the 4-byte relocation fields is equal (1,425 bytes); 1,428 bytes
are equal without filling any field.** The three functions are serde's `BinaryHeap` sequence visitor,
`<<BinaryHeap<Reverse<TwapHeapKey>> as Deserialize>::SeqVisitor as Visitor>::visit_seq`, instantiated for
`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`, at 0x184caf0, 0x2fd3320 and 0x48240f0 (three copies of the
state readers). It is serde library code for a first-party type, so the windows are component foundation with
dependency tag vendored-crates, like the BinaryHeap rmp readers that call them.

| #115 | Bytes | Called by (BinaryHeap reader) | Its callers (TwapTracker readers) | Heap push / element reader |
| --- | ---: | --- | --- | --- |
| 0x184caf0 | 511 | 0x1b24fb0 | 0x1909810 0x1c0a6c0 | 0x24b96e0 / 0x2d2c660 |
| 0x2fd3320 | 511 | 0x327da50 | 0x3135b00 0x3235f10 | 0x4545660 / 0x38cb1b0 |
| 0x48240f0 | 511 | 0x4944a50 | 0x48d49d0 0x48fa0e0 | 0x4ecb990 / 0x5a101d0 |

Every callee that the build defines has the body of the compiled function (`equal: true` in records.json); the rest
are allocator and panic entry points that the objects do not define (`equal: null`).

Observations
------------

- Each function has exactly one caller, a `BinaryHeap` rmp reader. Every caller of that reader states the name
  `TwapTracker` (through its visitor vtables) and refers to the field name `running_heap`. `replay.py` checks this
  chain from the #115 bytes.
- The element is 40 bytes: `with_capacity` is capped at 0x6666 = 1 MiB / 40.
- The harness of RE-001-node115-foundation-map-drop-visit-seq, which declares `running_heap: BinaryHeap<TwapHeapKey>`,
  compiles this reader to 474 bytes and matches none of the three (`control.py work/md/a` in offline.log). #115 moves each
  element once more through the stack (four extra `movaps`/`movups`).

Inference
---------

- With `running_heap: BinaryHeap<Reverse<TwapHeapKey>>` (the only change to the copied harness, in
  `harness/l/src/book.rs`) the reader is 511 bytes and equal outside relocations at all three addresses. The extra move is
  `Reverse<T>::deserialize`, which maps the read value into the wrapper. A min-heap of TWAP slices by next slice time is
  what the TwapTracker needs, and the heap push 0x24b96e0 is already labelled a minimum-queue insertion. A hand-written
  `Ord` would not add the move, so `Reverse` is the better-supported reading; it is not proved by any text.

Reproduce
---------

```
bash research/work-items/RE-001-node115-foundation-twap-heap-visit-seq/build.sh work/th/a 16
bash research/work-items/RE-001-node115-foundation-twap-heap-visit-seq/build.sh work/th/b 16
python3 -B research/work-items/RE-001-node115-foundation-twap-heap-visit-seq/replay.py work/th/a work/th/b
python3 -B research/work-items/RE-001-node115-foundation-twap-heap-visit-seq/replay.py
python3 -B -m unittest tests/test_foundation_twap_heap_visit_seq_115.py
```

`offline.log` holds the raw output of these commands and of the control build. Rust 1.95.0, 16 codegen units, as in
the packet the harness was copied from.

Limits
------

- `TwapTracker`'s own byte-string `visit_seq` (971 bytes, four copies) is still not matched: this change leaves its size
  as it was.
- Only this one reader is claimed; the rest of the copied harness is evidence of the earlier packets.
