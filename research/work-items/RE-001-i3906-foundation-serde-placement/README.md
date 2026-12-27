# RE-001 #3906 and RE-002 #11389 · Foundation JSON dependency placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison based on `8c274a9aeee`. Can the saved Rust 1.95.0 objects
and the recorded ELF destinations account for every byte of these seven
complete FDEs?

| Function | Initial equal bytes | Placed | Fields |
|---|---:|---:|---:|
| [RPC error](../RE-002-node115-rpc-error-entry/) at 0x173e180 | 369 | 409 | 10 |
| [Pretty number pairs](../RE-002-node115-pretty-number-pairs/) at 0x22f7460, 0x22f7ed0, 0x22f8440 | 2,085 | 2,247 | 48 |
| [Spot slab](../RE-002-i11389-spot-slab-entry/) at 0x4219a10 | 788 | 893 | 27 |
| [Update class](../RE-002-node115-update-class-entry/) at 0x50983d0 | 502 | 544 | 13 |
| [Log proxy](../RE-002-node115-flat-log/) at 0x50b4120 | 245 | 283 | 10 |

[Inputs](inputs.json) preserve the unplaced entries from #32263, #32265,
#32304, #32630 and #32817. Each source packet retains its Rust build,
controls and original negative results. The [replay](replay.py) encodes
22 PC32, 59 PLT32 and 27 GOTPCREL fields, each a signed 32-bit displacement
from the field end to the recorded destination or GOT slot. All RELA
addends are -4. Every placeholder must be zero and disjoint. The
seven byte strings are fixed before comparison to target text.
The existing operand audit checks opcode forms and destinations, including
dynamic relocation slots. All 4,376 [placed bytes](placed.bin) match
without masks. These functions keep their original dependency attribution
and extents.

The three arrays have one common 749-byte input. Their two writer calls
at offsets 216 and 422 use a different helper per FDE. The test rejects
all six wrong pairings, changes to each of the 108 destinations and
widths, shortened bodies, missing fields and overlap. The observed
destinations come from #115. This result does not establish independent
linker layout, helper identity, complete data coverage or node equivalence.

## Offline replay

From the repository root, run the following commands to compare with the
[saved output](offline.log) and exercise the controls.

```bash
p=research/work-items/RE-001-i3906-foundation-serde-placement
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest -v tests/test_foundation_serde_placement_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
