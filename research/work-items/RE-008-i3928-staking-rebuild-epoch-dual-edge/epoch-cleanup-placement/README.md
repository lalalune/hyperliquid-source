# RE-008 #3928 Epoch snapshot and validator slice placement

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae6a59838c4e59addbee7e6832c9745639a78d54. MIT replay.

## Evidence

Change types: non-ui

Proof of change: RE-008-alt-bridge-records supplies the raw Rust output
and relocation coordinates. Its census records operand categories.
Here the paired writer identifies all thirteen snapshot roles in order.
The three leading fields have the same offsets. The ten later fields
move together by 16 bytes. This mapping is checked against the original
relocation table. The writer body itself remains 1261 bytes.

The matched history destructor calls the snapshot from 0x3932f90 and
the history slice calls the validator slice from 0x45369ba. The sibling
validator-row-cleanup replay checks both iterator and tuple callees of
the slice. The tree at 0x3934c80 identifies the other iterator. Two
different calls use the same free slot as the tail jump in the snapshot,
with a further GOT load at +203. The unwrap site uses the first navigate
location checked in the row replay. Destination assignments are inferred
from these observations and previously inspected #115 operands. This
is a placement check, with no blind prediction claim.

## Implementation and comparison

Test results from offline.log, complete ELF VA FDEs, no masks:

| start | Rust body | raw | placed | S-4-P fields |
|---|---|---:|---:|---:|
| 0x38f6d60 | staking::EpochState drop | 1230 | 1277/1277 | 13 |
| 0x452bde0 | validator slice drop | 290 | 308/308 | 5 |

The two bodies gain 65 equal positions. Swapping iterator levels,
shifting each destination, flipping a bit in every byte individually
and truncating each body fail. The log contains raw compiler bytes,
references, target bytes, FDEs and GOT checks.

Snapshot +366 and tree +286 share 232 contiguous bytes ending before
the next conditional jump. The disassembly includes the +320 child
load, +318 length load and both jne back edges. Even branch displacements
agree. This sequence is absent from the paired Rust snapshot. This
localizes a loop layout difference without aligning mismatched bytes
or assigning the shared span any additional credit.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0:

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
d=$p/epoch-cleanup-placement
python3 -B "$d/check.py" >work/i3928/ep3928
cmp "$d/offline.log" work/i3928/ep3928
sha256sum -c "$d/MANIFEST.sha256"
~~~

Runtime logs: offline.log includes the checked row replay hash. That
replay builds the independent writer twice with its recorded options
and runs synthetic histories. The archived compiler sections are
hash-checked inputs from the sibling census, with no fresh compilation
claim for those two sections. No node execution.

## Limits

Suggest reviewing both existing dependency registrations for improved
equality only. No new coverage or gate. Unwind metadata, allocator and
linked ELF identity remain open. Next test whether cross-crate ThinLTO
reproduces this loop and the shorter slice in the paired writer.
