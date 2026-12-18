# RE-005 #3912 · VoteGlobalAction map cleanup

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs and ranges exclude the end. Input revision
f26232e2350666596b36899432c03a7c88b9b1ec, plus the sibling
[decoder placement](../RE-005-action-decoder-links-186c130/) and
[unwind](../RE-005-action-decoder-unwind-18a3bd0/) packets.
Static comparison only. No captured executable or harness ran.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Which destructor runs after the first reference-oracle map is dropped,
including when it unwinds? In [objects.json](objects.json), the same
local symbol occurs twice in each of five Rust builds. Its map key is
Index. The other map uses Unvalidated of PerpCoin. Both have values
UnvalidatedReferenceOracleConfigChange. The type names refer to the
independent RE-010 Rust model.

At [0x18a3bd0,0x18a3edb) the first call at +474 targets 0x18962d0.
The normal tail jump at +493 and cleanup call at +760 target 0x18952d0.
These instruction offsets precede the PLT32 fields by one. The sibling
unwind packet records LSDA [474,479) with landing pad +750, then
[760,765) with pad +773 and action 1. The second call's normal return
leads to _Unwind_Resume. The pad calls panic_in_cleanup through the GOT.

[comparison.json](comparison.json) records the two callees' own tables,
exact FDE extents and bytes. [0x18962d0,0x189633e) calls a BTreeMap
drop at 0x247ec90 and a VecDeque drop at 0x24fccd0. Only the range
[30,38) has a cleanup pad (+74). [0x18952d0,0x189540b) calls the
VecDeque drop at 0x24fdc10 with cleanup [87,95) → +283. Its two
dying_next calls select 0x2449960. The allocator references select
0x64df4a0 (RELATIVE addend 0x635de30). The unwind calls select 0x63f0a50.

## Implementation and comparison

[cleanup.py](cleanup.py) selects the parent by full Rust section and
relocation descriptors. Follow the local definitions in that object,
and the full external names across the same harness build. Scan all
equal-size FDEs starting in [0x1400000,0x2624460) for each of the seven
compiled local bodies. Exclude only actual four-byte ELF fields.
Candidate lists are in hits. Resolve copies using the three complete
jump-table groups from the placement packet.

The following ordering rule is an inference developed with these
examples. It does not establish a general linker order. For each
parent, take the last preceding VoteGlobalVaultModification (+315),
CValidatorAction (+331) and Index-map drop (+494, +761). Take the
first PerpCoin-map drop (+475) after the Index drop and before the
parent. Select the first NewPriorityRateDelayParams (+267) and
RawMarginTable (+299) between the Outcome and Validator drops.
Require a unique RegisterAssetRequest (+421) between parent and
Outcome. This last condition fails at 0x21da120, so abstain there.

All 23 selected fields agree across the three parents. Only 8 are used
at 0x18a3bd0. In particular +299 selects 0x18a61c0 and +421 selects
0x18a51f0. The previous peer-only misses remain in the sibling record.
The other parents at 0x1db1b80 and 0x21da120 supply all twelve map
operand predictions by unanimity, excluding both subject map bodies
from that vote. Write signed destination minus field VA minus four.
Each placed field and the first byte of each body fails a one-bit
corruption test. Alternate 0x21db5b0, 0x21d7520, 0x1893920 and
0x1892250 match fixed bytes and all their own relocation destinations
but would give different caller displacements. They receive no credit.

| Existing action-wire FDE | Raw before | Raw after | Remaining masks |
| --- | ---: | ---: | ---: |
| 0x18a3bd0 | 704/779 | 730/779 | 13 PLT32 |
| 0x18952d0 | 290/315 | 315/315 | 0 |

The first baseline includes the sibling placements. The second uses
RE-010 directly. 0x18962d0 goes from 92 to 110 of 110 in a control
only. Its window belongs to foundation. No new windows or gate change.

Both 24 and 16 units reproduce all seven local bodies and the three
nested collection drops outside relocations. For these ten extents the
CIE, placed FDE and any LSDA agree exactly using target record addresses
and personality slots. The remaining dying_next definition is 958 bytes
versus 938 at both sites. The independently linked RE-002 wave20
sysroot body at file offset 64892 agrees raw there. This does not fix
the harness mismatch. Five and four units produce 513 versus 315 for
the Index map and 275 versus 296 for the PerpCoin map's VecDeque drop.
Three units produce 79 versus 110 and 513 versus 315 for the maps.
No truncation or padding. Remaining gaps include nested relocations,
the other 13 parent transfers, the true type identities and component
denominator. Next compare the 426-byte SetBole drop at 0x18a2050 with
the 357-byte definition reached by +433.

## Reproduce

From repository root use the locked RE-010 deserializer harness,
Rust 1.95.0, ThinLTO, opt-level 3, overflow checks, save-temps and
x86_64-unknown-linux-gnu. [offline.log](offline.log) records the two
object passes, versions, inputs and tests. The second set was retained
as object files from a separate clean build.

```sh
p=research/work-items/RE-005-action-decoder-links-186c130
d=research/work-items/RE-005-action-vote-cleanup-18952d0
for dir in work/dec13 work/check14; do
  CARGO_BUILD_JOBS=4 python3 -B "$p/extract.py" --build "$dir"/{24,16,5,4,3}
  python3 -B "$d/cleanup.py" --objects "$dir"/{24,16,5,4,3}
done
python3 -B "$d/cleanup.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
```
