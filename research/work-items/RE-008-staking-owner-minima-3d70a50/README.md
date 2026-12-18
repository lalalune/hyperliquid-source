# RE-008 #3928 · Which stake enters active-owner ranking?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1 and the [jail weight probe](../RE-008-staking-jail-weights-3d6f520/)
for object unwind parsing and locked allocator inputs. Addresses are ELF
virtual addresses. All analysis is static.

## Observations

At 0x4224bb6 the weight builder 0x4224b30..0x42258c8 examines the map
at +16. It forms a 72-byte iterator at rsp+256 and calls 0x3d70a50 at
0x4224c9b. The result at rsp+232 feeds the length check and ranking
described in [active owner ranking](../RE-008-node115-staking-crate-map/active-owner-ranking/).

The complete collector FDE 0x3d70a50..0x3d70db0 advances a ring by 40,
switching spans on exhaustion. RAX points at the 20-byte key and RDX
at row+24. The other arm calls 0x37c2ef0 at 0x3d70acb and 0x3d70c83.
At 0x3d70ad5 the first load is `48 8b 1a` (RBX from [RDX]). At 0x3d70c91
the loop uses `48 8b 2a` (RBP from [RDX]). The output stride is 32, with
that word at +24. The initial capacity takes the remaining count plus
one with saturation and a floor of four. Empty input returns capacity
and length zero with pointer word eight. Growth passes alignment eight
and size 32 to 0x43bd910.

## Interpretation and comparison

[probe.rs](probe.rs) projects the first word of each stake pair in
iteration order. Epoch minimum and current balance are inferred from the
[update path](../RE-008-node115-staking-crate-map/active-owner-ranking/)
at 0x42259f2. Substituting the second word still emits 864 bytes but
changes the two loads to `48 8b 5a 08` and `48 8b 6a 08`. This separates
the projection from the [current-stake view](../RE-008-i3928-current-stakes-115/).

| Start | Raw equal | Placed equal | Codegen units | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x3d70a50 | 833/864 | 864/864 | 16 | 24 |
| 0x43bd910 | 130/142 | 142/142 | 16 | absent |
| 0x37c2ef0 | 536/552 | 552/552 | 1 | 16 |

Only the collector adds a staking window. The sixteen-unit caller's two
tree references bind to one symbol, which emits 520 bytes against 552.
The separate one-unit rebuild agrees on the full tree step, including
navigate.rs at (534,47) and (161,36). The exported function pointer keeps
that symbol available. The inlining threshold of 150 is a probe choice.
With default inlining the initial sixteen-unit trial produced 1272 bytes
and inlined the later tree step.

[census.json](census.json) includes both tree bodies, the negative
control, hashes, symbols, relocation fields and unwind records.
[bodies.bin](bodies.bin) contains the placed collector. No masks.
The eight displacements use four PLT32 and four GOTPCREL fields with
addend -4. Positions come from the object. Destinations are observed
constraints, with GOT slots checked against dynamic relocations. Compare
CFI excluding the CIE personality field, FDE header through initial PC,
LSDA displacement and trailing zero padding. LSDA reads use the object
length at each target pointer. No vtable dispatch identified here.
Allocator, unwind, panic and finish_grow bodies, simultaneous linked
layout and full component coverage remain open. No gate change. Next
compare how 0x4224b30 consumes ranked rows at 0x42250d3.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, pyelftools 0.33 and
rustc 1.95.0 (59807616e). The checker copies src/node115-base/src/l1_map.rs,
uses the wave 2 jailing lock for tikv-jemallocator, repeats each ThinLTO
build, and runs only independent Rust tests with the default allocator.

```sh
p=research/work-items/RE-008-staking-owner-minima-3d70a50
python3 -B "$p/census.py" >work/owner-minima.log
cmp "$p/offline.log" work/owner-minima.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4224b30 --stop-address=0x42258c8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d70a50 --stop-address=0x3d70db0 artifacts/node/115/hl-node
```

[Offline log](offline.log) covers empty, singleton, capacity boundaries,
64 and 65 rows, wrapped storage, trees, zero and maximum weights. The
checker rejects altered addends, displaced destinations, a shifted or
shortened target and a bit-zero flip at every placed byte.
