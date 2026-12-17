# RE-009 #3923 - Match 26 root list and index visitors that are called directly

Target: Linux x86-64 hl-node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, component abci.

Question: [RE-002 root lists](../RE-002-node115-elf-root-lists/README.md) matched list and
index visitors that a root constructor names in a descriptor. Which other functions are
instances of the same two generics, and with which item layouts?

## Result

[replay.py](replay.py) compares the layouts in [lists.rs](lists.rs) with every #115 FDE of a
compiled length that RE-002 did not match. 26 complete FDEs, 10,774 bytes, equal a compiled
body outside 968 bytes of relocation fields. 9,833 bytes are equal before any relocation is
applied, and no operand is filled in from the target. 25 are the Vec form and one, 0x46a43e0,
is the 72-byte index with a 20-byte key and an 80-byte value.

Containers, extractor and matcher are those of RE-002. This packet supplies 18 item layouts
and the index layout. A match needs the item, key, value and length descriptors to carry the
compiled size and alignment, the helper to be a matched child-list helper with the same child
count, and all imports and the unwind stub to resolve to the expected functions.

Observed: none of the 26 appears in a RELATIVE relocation. Each is the target of exactly one
direct call or jump, listed as sites in [records.json](records.json). 19 of the sites lie in
0x4507910 to 0x4507a30.

Inferred: the item layouts come from the descriptors, so the match confirms them. The
containers and the traversal order are the RE-002 model. repr(C) pins the index entry order
here and does not claim that the target does.

Unknown: type names, leaf contents and the meaning of the calling wrappers. LSDAs are not
compared. Models 19 to 21 match nothing new. They keep the three-child helper out of line,
and the small-payload build only satisfies the shared extractor. No acceptance gate changes.

## Registration

24 of the 26 functions, 9,956 bytes, are newly registered by this packet. Already registered as
exact copies by RE-001 #11355, and not registered again here: 0x3d69220, 0x3d6ada0.

## Reproduce from the repository root

```bash
p=research/work-items/RE-009-i3923-abci-root-lists-wave2-115
for d in work/build-a work/build-b; do bash $p/build.sh $d; done
work/build-a/large-test
python3 -B $p/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_root_lists_wave2_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units. The tests
reject a wrong leaf size for each match and every changed unmasked byte of each body. Raw
output is in [offline.log](offline.log). No captured code was run.
