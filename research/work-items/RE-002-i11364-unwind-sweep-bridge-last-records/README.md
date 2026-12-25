# RE-002 #11364, RE-011 #3917: the last twelve unwind records of bridge

Target: node #115 only (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as data, never run.

**Question.** For twelve functions with a matched body the whole unwind record had not been shown equal: five differed in the padding at the end, and for seven
the personality routine and the types of the exception table had not been compared. Does the same source give the whole record?

**Result.** Yes, for all twelve: address range, call frame program, CIE, personality routine, exception table and its types. The code outside relocation fields is equal in the
same objects. `results.tsv` is read by `tools/unwind_registry.py`.

LLVM pads the last record of an object to 8 bytes and the others to 4. In the small probes the function in question often came last. `build.py` compiles
a copy of each packet with one more function that is emitted later in the same object:

| Functions | Change to the copy |
| --- | --- |
| 0x368a570 0x3676390 0x44d69f0 0x44d7210 0x44d83f0 0x4526e40 | a small function at the end of the probe |
| 0x44d6680 | a small method of `Owner`; other places changed how the code was divided into units, and with it the code or the padding |
| 0x44d7f10, 0x3cecbf0 | a generic function in the module of the function, used once by the probe |
| 0x155ca60 | a second use of the same iterator adapter with another closure |
| 0x3f0e670 | a small function, and the stand-in for the vote insert 0x368d380 may unwind (the edit of [unwinding_callee.py](../RE-011-i3917-bridge-unwind-objects/unwinding_callee.py)) |
| 0x3675e90 | none; the record of the packet's own source is equal |

## Limits

- The added functions are not in #115. They show that the padding comes from the place in the object, not which function follows in the node.
- For 0x3f0e670 the record holds only if the callee may unwind. #115 has a call-site entry for that call; the stand-in is ours.
- No registry row, owner or gate changes. The compiler flags are those of the packets; `-import-instr-limit` and `-inline-threshold` stay where they were needed.
- For six cases the packet's own `verify.py` runs in the copy. Some of them stop after the build, at the registry, which is not part of the copy. That
  result is not used: only the objects are, and `verify.py` here compares them.

## Reproduce

    python3 -B verify.py --check
    python3 -B verify.py --self-test
    python3 -B build.py OUT && python3 -B verify.py --objects OUT     # about two minutes, offline; two clean builds agreed
