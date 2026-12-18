# RE-005 #3912 · Resolving the remaining calls from SendAssetAction and its peers

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `de52b99cd9` plus the [first 50 writers](../RE-005-action-payload-links-24064f0/)
and [other 25 writers](../RE-005-action-writers-24064f0/). Static only.
Can compiled definitions identify any of the remaining 51 calls, and can
other writers place any of the eight residual literals?

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

[The disassembly](offline.log) shows calls at 0x2407535, 0x2407552,
0x240757d and 0x24075a1 in SendAssetAction [0x2407270,0x240770b).
The first and third call the same string field writer at 0x24586c0
(120 bytes). The fourth calls 0x2459630 (133 bytes). The second passes
the words at +0x68 and +0x70 to [0x24599a0,0x2459a8e). No other
writer in the set supplies this call destination. The Rust specialization
matches all 226 fixed bytes of this 238-byte FDE. Its three nested
operands point to 0x25e8bf0 and twice to 0x231e050. Placing the four
compiler PLT32 fields brings the caller from 1,167 to 1,179 equal bytes.

[objects.json](objects.json) retains object hashes, full caller and callee
symbols, binding, raw compiled callee bytes and ordered relocation records.
[comparison.json](comparison.json) records ELF VAs with exclusive ends,
each callee alternative, its nested targets, witness sites (writer VA,
field offset), actual and predicted destinations and remaining masks.
[placed.bin](placed.bin) contains the 24 improved writers only, 16,495 bytes.

## Method and controls

[edges.py](edges.py) uses the pinned [RE-010 Rust source and harness](../RE-010-alt-action-serializers/).
It rechecks the 75 complete unlinked writer bodies, literals and tables.
For each call it requires the caller's original object bytes, relocation
sequence, referents and full symbol alternative. It looks first in that
object, then among nonlocal definitions in the same binary and build.
The 51 sites have 350 build alternatives referencing 298 object definitions.

Search every #115 FDE starting in [0x1400000,0x2624460) except these 75
writers. Require equal extent, all bytes outside four-byte compiler
relocations and all recovered literal and table contents. Keep all matches.
A call requires a single candidate or a unique peer destination that is
also a candidate. Eight placements need such disambiguation. A peer must
be a different writer sharing a possible full symbol in the same build,
or the same literal bytes. Ties and contradictions stay unplaced.
Peer tests are correlated within this known set. Uniqueness applies only
to the lane. The inference predicts an operand before reading its value
and fails on any refutation. Only signed S − P − 4 is written at the
original PC32 or PLT32 fields. No target instruction is copied.

A flipped fixed bit fails in all 409 matching object/FDE pairs, including
alternative builds and ambiguous matches. A shifted destination fails 34
times. Each of the 30 measured writers rejects a one-bit opcode mutation.
The length and referent controls in the upstream test remain applicable.
At 0x240f720 +395 the 55-byte destinationChainId candidates 0x2457430 and
0x2457580 both survive. At 0x240c1e0 +222 none of the six matches is the
observed 0x2590810. Both fields remain masked. At 0x240eef0 the different
builds of the addressEncoding and data writers cannot replace definitions
called from the matched object. Offsets +724 and +809 stay open.

## Reproduce

For clean builds use the [original RE-010 Rust inputs](../RE-005-action-payload-links-24064f0/README.md#reproduce)
from 9ec94ebe8c. The newer separate-unit harness changed the objects.
Replay the recorded comparisons in the current tree.

From repository root on Linux x86-64 with Python 3.12 and rustc 1.95.0.
The two build scripts use locked offline Cargo, x86_64-unknown-linux-gnu,
ThinLTO, opt-level 3, overflow checks, save-temps and four jobs. Use new
directories. Repeat with a second empty pair for the two-build check.
The two extracts agree byte for byte, including the object hashes.

```sh
a=research/work-items/RE-005-action-payload-links-24064f0
b=research/work-items/RE-005-action-writers-24064f0
d=research/work-items/RE-005-action-callees-2407270
python3 -B "$a/links.py" --build work/first
python3 -B "$b/reverse.py" --build work/second
python3 -B "$d/edges.py" --objects work/first/DEFAULT24 work/first/DEFAULT6 work/second/INLINE16 work/second/DEFAULT12 work/second/INLINE4
python3 -B "$d/edges.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_serializers_115.py
objdump -d -Mintel --start-address=0x240751b --stop-address=0x24075b1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24599a0 --stop-address=0x2459a8e artifacts/node/115/hl-node
make verify catalogue-check
```

## Results and limitations

27 calls to 18 distinct FDEs and seven literals placed. The 75 existing
writers gain 112 equal bytes, moving from 42,547 to 42,659 of 42,736.
60 now agree raw at measured placement, up from 45. The other 15 retain
24 calls and one literal. No new windows, twin credit or gate change.
Nested symbols, data, GOT and vtables are not closed by the callee search.
The original writer frame evidence stands. Callee unwind, complete linker
layout, external targets and the full component denominator remain open.
Next compare the value type passed at 0x240c1e0 +222 with the 258-byte
0x2590810 specialization.
