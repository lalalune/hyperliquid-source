# RE-008 #3926 · Optional stakes in consensus epoch JSON

Linux x86-64 node #115, consensus. Target `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 30f55e80c9. Static partial comparison. All ranges are ELF VAs
with exclusive ends.

## Evidence

The [option study](../RE-001-i3929-w14n10-stakes-json-option/README.md)
established the branch and field order without a compiled match.
The [epoch serializer](../RE-008-node115-consensus-identity-batch-32/README.md)
0x595f490..0x595f649 passes input+32 and the six bytes `stakes`
at 0x9383ef to 0x5110840. This adapter calls 0x4d52510 at 0x51108fd.

At 0x4d52529 equality with 0x8000000000000001 selects the null
result, decrementing the tag and bypassing allocation. Otherwise
the map constructor gets Some(2) and the first field uses
`validator_to_stake` at 0x917330 and the original input. Only a zero
result reaches `hard_validators` at 0x917342 with input+32. Success
ends the map through 0x64e6448. Field errors set the outer tag to
0x8000000000000005 and release the partial map through 0x4df8560.
The landing pad at 0x4d52667 reaches the same destructor.

[probe.rs](probe.rs) uses the actual serde_json value serializer.
The ring/tree layout gives the outer option its observed niche.
The adapter at 0x51120f0 constructs two spans of 32-byte entries
or tree state and calls 0x4ffdd80. The second adapter calls
0x50172f0. Both destinations are registered collect_seq instances.
The 20-byte key, weight type, hard-validator container and element
encoding remain hypotheses. This is a specialization of the enclosing
option and two-field object only.

## Comparison

One complete FDE 0x4d52510..0x4d52680 and full STT_FUNC, 368 bytes,
332 raw equal, 328/328 equal outside relocations. One relocation-qualified
window, zero raw-equal. Two builds agree. [census.py](census.py) checks
both literals in the object and target, both field addresses, both
cleanup calls, all three RELATIVE slots and the resume PLT jump slot.
Only ten four-byte PC32, PLT32 or GOTPCREL operands are masked.
All addends are -4. S + A - P at those destinations reproduces
368/368 bytes. CIE apart from the personality pointer, range, CFI apart
from trailing padding and all 40 LSDA bytes agree. Record links and
relocated frame pointers are excluded. No vtable dispatch here.

[Records](census.json) index [object bytes](bodies.bin).
[Offline output](offline.log) preserves hashes, offsets and unmatched
callee lengths. All 368 low-bit mutations, truncation and extension fail.
Requesting capacity one changes only +0x31. This is a code generation
control and makes no claim about the resulting JSON.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools,
Cargo and rustc 1.95.0. [build.sh](build.sh) adapts the MIT
[concise cleanup build](../RE-008-node115-concise-cleanup/build.sh).
It uses both existing locked offline dependency builds for serde 1.0.229,
serde_json 1.0.154 and tikv-jemallocator 0.6.0. The object uses O3,
16 units, ThinLTO, checked overflow, PIE and inline threshold 225.
No captured binary or model runs.

```sh
d=research/work-items/RE-008-node115-optional-stakes
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/optional-stakes.log
cmp "$d/offline.log" work/optional-stakes.log
objdump -d -Mintel --start-address=0x4d52510 --stop-address=0x4d52680 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51121ae --stop-address=0x511226e artifacts/node/115/hl-node
```

The two field helpers measure 919 versus 759 and 615 versus 580.
The destructor measures 353 versus 323. No helper registration,
linked layout, runtime compatibility or gate change. Next compare
the key allocation and raw-value path at 0x5110840 with this field
serializer kept out of line.
