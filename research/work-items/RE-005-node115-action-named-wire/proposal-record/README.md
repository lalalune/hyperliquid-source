# RE-005 #3912 · Seven-field governance proposal writer

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8e387c392eca43c3b3483e31bcde18bd18a6b1ed. Static observations
and independent Rust. The proposal name is inferred from the field set.

## Reproduce

From the repository root run
`bash research/work-items/RE-005-node115-action-named-wire/proposal-record/test.sh`.
tests.log records tool versions and offline results with the checkout prefix
removed. Regenerate caller.asm with
`objdump -d -Mintel --start-address=0x241d410 --stop-address=0x241d7c8 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'`.
No captured executable runs. The Python replay uses the RE-015 evaluator.

## Evidence

target.log begins with ELF VA FDE bounds, body hashes and literal bytes.
The full caller [0x241d410,0x241d7c8) emits 97 or 87 for modes 0 and 1.
Pointer and length pairs at +8/+16 and +32/+40 supply title and description.
At 0x241d584 the end call passes Time (0x459f78, length four) and +88.
The votes call at 0x241d5c2 takes +48. The proposer at +100 enters
0x24a5850, including the verified GOT edge to 0x2eabb50. A qword at +80
feeds the quorum helper before a dword at +120 enters the category helper.
Only DL is read there. The high bytes in the fixture are synthetic.
There is no trailing nonce in this body.

## Implementation and comparison

Previously the two final fields were separate Rust writers.
src/node115-governance-codec/src/proposal.rs now composes the record.
Callers provide end and votes writers. The replay checks both argument
layouts and substitutes c0 and 90 to distinguish positions. Neither value
is evidence for the nested encoding. Growth and memcpy are modeled.
The other field writers follow target instructions. Wire rows give mode,
category, title byte count, quorum and body hex. The title repeats T,
description is xyz and proposer bytes increase from zero through nineteen.

All 40 combinations passed at two capacities. For each combination replay
also injects failure before each non-growth helper (7 array, 9 map).
All 320 stops preserved exactly the preceding output. Register errors
flow through 0x241d636 or 0x241d669 and stack triples through 0x241d657
or 0x241d67b. Fault rows retain both nested cases and one complete example
per mode, giving callee, prefix without abc and result bytes. Rust checks
80 successes and 160 nested error prefixes with two capacities. Four
additional header-only comparisons stop at 0x25e8ce3 before copying.
The Rust u32 text bound is an API precondition.

## Results and limitations

Three bit changes detected offset or status drift. Initially shifting
the category offset into synthetic byte 34 hex left the defined jump table
and stopped evaluation outside .text. The retained control uses zero in
that byte to compare two defined arms. No undefined tag behavior claimed.
No normalization, compiled identity, allocation failure, signing, caller
ownership or gate claim. Next recover votes collection iteration and
empty encoding from 0x2d57390 and its downstream writer.
