# RE-005 #3917 · Withdrawal caller guard and native input projection

Component bridge, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. MIT, no reference source.

## Evidence

Change types: non-ui
Test results: From root run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-caller-guard/run.sh`. Six locked offline Cargo tests passed. See [offline.log](offline.log) for versions, source hashes, FDE hash, linked ELF VAs, raw instructions, controls and comparison.
Proof of change: Previously only a four-argument unconditional encoder existed. The new Rust entry in src/node115-bridge-request-abi takes an initialized R8 snapshot and distinguishes the last included word from the first rejected word before encoding.
Runtime logs: [Offline replay](offline.log). Only source-built code ran.

## Reproduce and observations

The replay rechecks the [caller](../../RE-005-node115-bridge-caller-source-fields/README.md)
including the complete FDE 0x44d7210..0x44d7860 (file offset 0x44d6210).
At 0x44d7227 R13 gets the first qword. CMP/JAE at 0x44d727a..0x44d7283
selects 0x44d730e for unsigned values >= 0x0ccccccccccccccc.
The stores there initialize a u16 at output +0 and the original qword at +8,
then jump to the shared return at 0x44d73f9. Otherwise six moves project
R8[88..128] to record[1..41] and R8[0..16] to record[48..64].
The call at 0x44d72ed uses slot 0x64eaae8 to 0x4526e40.
The [producer](../../RE-005-node115-bridge-input-producers/README.md)
and [ABI verifier](../verify.py) support the continuation via 0x4526230,
tag 5 at 0x45267ed, 0x44e96a0 and encoder slot 0x64e0140.

## Implementation and comparison

Capstone-derived load/store spans, guard immediate and rejection tag feed a
static oracle with the parent packet's five-head/two-tail rules. Synthetic
one-hot inputs cover 1024 bits plus six boundary fixtures. Both opt-levels
0 and 3 match 1022 encodings and eight rejections each. The probe packs
only the initialized error fields. Branch and source displacement mutations
failed checks. No masks, machine-code comparison or registration.

## Results and limitations

Successful downstream construction is assumed. The guard belongs to this
caller alone. The copied 128 bytes describe accessible fields, not an
inferred type size. No claims about authorization, units, signing, helper
identity, runtime equivalence or full gates. Next trace how the two words
and addresses split between the later lookup key and request value.
