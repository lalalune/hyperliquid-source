# RE-005 #3912 · OutcomeDeployOperation equality

Linux x86-64 node #115, component action-wire, ELF VA, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Neither node nor probe executed.

## Observations

Two different complete .text FDEs implement the same compiled comparison.
One Rust symbol supplies the object bytes. Both target instances are new
and disjoint, 2,186 bytes total. There is no separate credit for helpers.

| Start | End exclusive | Inbound instruction VAs | Raw object | Raw placed |
| --- | --- | --- | ---: | ---: |
| 0x4e0a200 | 0x4e0a645 | tail jumps 0x4e09177, 0x4e0b7a6 | 993 | 1093 |
| 0x4ef64c0 | 0x4ef6905 | calls 0x4e425b9, 0x4e43cb4 | 993 | 1093 |

The [ordering build](../RE-005-settlement-4d3cf40/) produces a 1,192-byte
equality function. At +0x9d here the code jumps to a 74-byte comparison
of a string followed by a map. At +0x188 it calls an 88-byte comparison
of two strings. At +0x3fd it jumps to a slice comparison instead of
iterating inline. In exploratory builds outlining the string pair alone
left the standalone template comparison inline (1,141 bytes). Forcing
both template contexts through the same out-of-line method moved the
slice loop into this function (1,131 bytes).

## Reconstruction and limits

[outline.patch](outline.patch) applies to the locked MIT vote probe in
`57a0c00641`. Use a name pair for the settlement, retain a generic
standalone TemplateInstance equality and ordering implementation out of line, and derive the
element comparison for the same fields in the vector context. This
models different inlining choices. The source names, type split and
generic parameter are inferences. Keeping derived ordering for the standalone template made
the enclosing order comparison 1,800 bytes instead of 1,720. Keeping
its lexicographic comparison out of line too fixes that regression.
Both clean builds reproduce the settlement, deployment and validator
ordering bodies at 0x4d3cb30, 0x4d3cf40 and 0x4d3d990. Their 2,659
bytes and frame programs agree with the earlier packet after rerunning
its placement with all five extents hidden. No additional ordering
credit. The ordering packet now pins its original source because the change to
name pairs in `f4f05072e6` changed its compiler records on a fresh build.

[census.py](census.py) reuses the vote packet's ELF and compiler readers.
[census.json](census.json) includes the raw object and all fields, helpers,
frame programs, candidate sets and placements. [bodies.bin](bodies.bin)
contains the two placed bodies. Each of 27 zero fields per body is a
four-byte displacement with addend -4. Apply destination minus next PC.
No masks remain after placement.

* Resolve 13 bcmp references from the dynamic import at 0x64df9f8 and
  one 13-arm switch from its complete offset vector in .rodata
  (0x915ad4 and 0x9184c4).
* For each measured body separately, fill its bytes with 00 then ff.
  Check the other instance against the object. Four helper symbols
  each have two equivalent lane FDEs outside their relocation fields.
  Pair them in increasing VA order, requiring the peer to agree. These
  are TemplateInstance, NamePair, Template (called twice) and OutcomeArgs.
  The order is a layout inference. Swapping any of the five calls fails.
* Use the peer's corresponding destination for the other eight calls.
  Five slice helper bodies agree outside their relocations. The map at
  0x4e07d10 (two sites) has 425 bytes against 863 compiled. The tree
  comparison at 0x5241290 has 1,419 against 1,344. Only the destinations
  of these three sites are explained. The two predictions depend on
  each other's shared calls. No independent linker layout is claimed.

[Controls](offline.log) include identical fresh compiler records, stable
predictions under both fills, flipped endpoints and fields, truncation
and extension. CIE bytes and CFI instructions including padding match,
excluding frame addresses and pointers. Neither instance has an LSDA.
Both placed bodies match exactly, zero normalized-only or unmatched
in this pair. Recursive helper identity,
the component denominator and whole-ELF identity remain open. No gate change.

## Reproduce

From a checkout containing `57a0c00641`, Linux x86-64, Rust 1.95.0,
GNU binutils 2.42, Python 3.12, fresh output directories.

```sh
d=research/work-items/RE-005-outcome-eq-4e0a200
bash "$d/build.sh" work/eq5-c
bash "$d/build.sh" work/eq5-d
python3 -B "$d/census.py" --builds work/eq5-c work/eq5-d
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4e0a200 --stop-address=0x4e0a645 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4ef64c0 --stop-address=0x4ef6905 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4e08ed0 --stop-address=0x4e43cb9 artifacts/node/115/hl-node | grep -E '(jmp|call) +4(e0a200|ef64c0) '
```

Append `--write --register` to the two-build check to regenerate via
register_census_delta on the action-wire shard and byte_windows_io
for its pins. Run `make catalogue` afterwards.
