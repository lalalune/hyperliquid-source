# RE-012 #3927 | Broadcast channel construction at 0x5964590

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is the [NV stream capacity constructor](../RE-001-node115-nv-broadcast-channel-capacity/README.md).
Its entry in `research/byte-windows/re-002-node115-broadcast-channel-new.json`
stays under foundation, dependency vendored-crates. The original compiler
object and comparison remain as the prior candidate.

## Observations and method

The [original probe](../RE-002-node115-broadcast-channel-new/README.md)
rebuilds the 377-byte function with 13 zero relocation fields. Its unwind
program and 52-byte exception table compare equal. [place.py](place.py)
uses the original symbol bindings for this specific image. Two diagnostic
strings each have one occurrence in the image. For each of seven GOT
references the dynamic relocation table gives one slot for the bound
address. The PLT jump for the unwind call resolves to the import
`_Unwind_Resume`. The other three direct calls lead to two functions.

| Offset in constructor | Destination | Independent comparison |
| --- | --- | --- |
| 99 | 0x4e00a30 | All 438 bytes of the 48-byte slot collector in fp-node-runtime |
| 337, 359 | 0x594de60 | All 225 bytes of the slot buffer cleanup in action-dispatch-p02 |

The [comparison](comparison.json) records both callee window IDs, digests
and all field assignments. Each signed little-endian displacement is the
address of the constant, function, PLT entry or slot minus the address just
after the field. The script writes only the thirteen disjoint four-byte
fields of the compiled object. It compares the result with the complete
target FDE after placement. The unmasked count rises from 333 to 377.

The probe uses a stand-in event type. Its own collector and cleanup are
461 and 254 bytes, respectively. Those mismatches remain. The two separate
callee comparisons verify the assigned destinations without establishing
the concrete payload type, link order, or identity of one combined build.
The original symbol bindings were measured on #115. No gate changes.

## Evidence

Change types: non-ui

Test results: [Offline commands and outputs](offline.log) include the
rebuild, original controls, placement, 12 focused tests and inventory replay.
The new tests perturb each destination, reject nonempty and overlapping
fields, redirect a GOT entry and the unwind import, and check the retained
candidate. The original probe reports two inapplicable controls.

Proof of change: Run
`python3 -B research/work-items/RE-012-i3927-broadcast-placement/place.py`
from the repository root. It replays the unplaced object, checks both
callees and compares the result with the recorded 377 bytes. No mask is
applied to the placed body.

Runtime logs: [Offline log](offline.log) and [field list](comparison.json).
No captured binary was executed.
