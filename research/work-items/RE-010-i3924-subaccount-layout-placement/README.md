# RE-010 #3924 · Subaccount dispatch layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The earlier [arm 6 reconstruction](../RE-010-i3924-ad23-subaccount/)
already reported equality after measuring call destinations. Here the
question is whether two outstanding registry comparisons can be reproduced
using the timed copy and other callers without reading either target body
or the original list of destination addresses during placement.

| Handler | Start | Size | Before | After | Timed fields | Other fields |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Central | 0x285c7e0 | 2491 | 2389 | 2491 | 12 | 15 |
| Recording | 0x5343700 | 2621 | 2525 | 2621 | 22 | 3 |

The two complete bodies gain 198 raw-equal bytes in total. The independently
registered timed function at 0x5342e30 remains unchanged.

## Reconstruction

The optional rebuild compiles the original create.rs in three temporary
directories with Rust 1.95.0 for x86_64-unknown-linux-gnu, release ThinLTO,
overflow checks and 16 codegen units. It verifies the complete create
symbol and every compiler relocation against the archived input, then
passes the fresh bodies and fields to the placer. No compiled application
or node code is executed.

[verify.py](verify.py) reads each timed operand and builds a table by
compiler symbol role and field kind. Repeated uses of a role must agree.
All 52 placements use S + A − P in nonoverlapping four-byte zero fields
with A = −4. GOT references use the slot as S. Compiler roles specific to
the central or recording layout use the independent witnesses below.
Field offsets in the verifier refer to the displacement, not the opcode.

| Source witness | FDE start | Responsibilities |
| --- | --- | --- |
| RE-004-node115-fees-stake-gate | 0x2c59480, 0x55cfa30 | Volume, location, overflow slot, recording fold |
| RE-010-node115-wrapped-action-caller | 0x2c69220 | Central table lookup and user default |
| RE-010-i3924-ad23-reassess | 0x2bed270 | Central policy lookup and settings default |
| RE-007-risk-spotdebit-115 | 0x22e6390 | Central holding entry and default |
| RE-004-node115-agy-assets-relocation-fields | 0x51fb310, 0x51fbe10 | Recording clock slot and event call |

The three central table callers also agree on the same opaque map
indexing helper. The overflow Location must point to the recorded
impl_ntl.rs suffix at line 682, column 1. The clock call and event
recorder must agree across both asset witnesses.

A control replaces both target bodies with zeros and rejects any read
of their ranges during prediction. Other tests cross the volume witnesses,
remove the recording override, alter a placeholder or addend, and check
instruction type. The final comparison separately checks the FDE ranges
and all output bytes.

This is target-assisted placement. Witness roles were chosen after
examining prior evidence. It does not establish an independent link,
callee equivalence, runtime behavior or an acceptance gate.

## Replay

From the repository root with the pinned artifact and Python dependencies:

```sh
p=research/work-items/RE-010-i3924-subaccount-layout-placement
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_subaccount_layout_placement_115.py -v
```

Omit --rebuild to replay just the original stored objects.
