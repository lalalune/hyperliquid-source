# RE-009 #3923 - Match 45 root map visitors that are called directly

Target: Linux x86-64 hl-node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, component abci.

Question: [RE-002 root maps](../RE-002-node115-elf-root-maps/README.md) matched the
two-representation map visitors that a root constructor names in a descriptor. Which
other functions are instances of the same generic, and with which key and value layouts?

## Result

[replay.py](replay.py) compares the compiled layouts in [maps.rs](maps.rs) with every #115
FDE of a compiled length that RE-002 did not match. 45 complete FDEs, 42,892 bytes, equal a
compiled body outside 2,876 bytes of relocation fields. 40,064 bytes are equal before any
relocation is applied, and no operand is filled in from the target.

The generic, the allocator model, the extractor and the matcher are those of RE-002. This
packet adds 28 key and value layouts. A match needs all of the following:

* The key, value and length descriptors named by the function carry the compiled size and
  alignment, and each compiled descriptor binds to one address.
* The B-tree step called by the function reads the node header at the compiled offsets.
* The three-child helper checks for three children, imports resolve through RELATIVE GOT
  slots to the expected functions, and the last call reaches the unwind resume stub.

Observed: 44 of the 45 functions appear in no RELATIVE relocation, and each is the target of
one or two direct calls or jumps, listed as sites in [records.json](records.json). That is
why a population built from descriptors missed them. 0x3c57ad0 is in a descriptor. It is the
946-byte form, in which the value and the length share one 8-byte descriptor.

Inferred: the key and value layouts come from the descriptors, so the match confirms them.
Container, iteration order and argument order are the RE-002 model. The length type being the
same type as the value of 0x3c57ad0 follows from the shared descriptor.

Unknown: field names, leaf contents, the caller of each wrapper, and the bodies of the
three-child helpers and B-tree steps. The steps are checked by node offsets only and are not
credited. LSDAs are not compared. No acceptance gate changes.

## Registration

43 of the 45 functions, 40,990 bytes, are newly registered by this packet. Already registered as
exact copies by RE-001 #11355, and not registered again here: 0x3c4e4b0, 0x3c5a430.

## Reproduce from the repository root

```bash
p=research/work-items/RE-009-i3923-abci-root-maps-wave2-115
for d in work/maps-a work/maps-b; do bash $p/build.sh $d; done
work/maps-a/maps-test
python3 -B $p/replay.py work/maps-a work/maps-b
python3 -B -m unittest -v tests/test_i3923_root_maps_wave2_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units. The tests
reject a wrong leaf size, a wrong node offset and every changed unmasked byte of one body.
Raw output is in [offline.log](offline.log). No captured code was run.
