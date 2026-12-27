# RE-006 #3915: clone of a 0x80-byte value with a small ordered map and a queue, 0x51f8a10

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`, as registered.

Question: which source gives the complete FDE [0x51f8a10,0x51f8b5e), so far registered with 242 of 334 equal bytes
([RE-006-node115-l1map-holder-clone-candidate](../RE-006-node115-l1map-holder-clone-candidate/))?

Result: **334 bytes, 305 raw equal, 302 of 302 outside 8 relocation fields.** The row keeps its id, the old candidate
stays in it as `prior_candidate`.

## Observations

The value holds two 16-byte values at +0x00 and +0x10, a third one at +0x20 that is read only after the clones, a queue of
32-byte items at +0x30 (0x58563d0), a map at +0x50 that is a tree (0x522a880) or a ring of 24-byte pairs (0x584e7a0), and 16
bytes at +0x70 that are read before the clones and written last.

## What decided the match

* Plain Rust layout. The earlier source fixed the offsets with `repr(C)` and needed a `Cell`. If the three 16-byte values are
  tagged words, the compiler itself puts them, the queue, the map and the plain pair at the observed offsets.
* The result is written in declaration order (first, second, map, queue, third, pair), but the pair is cloned before the map.
  So the clone lists its fields in another order than the declaration. A derived clone does not give this: its pair is read
  last (319 bytes) or written third (same length, 70 bytes differ).
* The map is a newtype with a derived clone around the enum.

Four codegen units. The type is not identified; all names are ours, and so is the reading of the tagged words.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results.

Equal outside their own fields: the ring clone 0x584e7a0, the queue clone 0x58563d0, the panic functions 0x1680c10 and
0x1680cab; the panic location at +0x129 is the same (`btree/map.rs` 306:46). `_Unwind_Resume` (0x63f0a50) is outside the build.

Two callees do **not** have the body of #115: the subtree clone 0x522a880 (993 bytes in #115, 906 here) and the drop called on
the unwind path 0x51b20b0 (171 bytes in #115, 43 here). Both depend on key and value types that this harness only represents by
size, so they are bound by address, and the types of the map stay open.

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-holder-clone-51f8a10
sh $d/build.sh work/holder-clone
python3 -B $d/verify.py --objects work/holder-clone
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_orderbook_holder_clone_51f8a10_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run. No gate changes.
