# RE-008 #3926 signed rules result provenance

Consensus on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 879d23d14383b17398e6956a75c78b7e77250422. Independent MIT Rust.

## Replay

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/rules-replay/check.sh`.
[Offline log](offline.log) records source hashes, tool versions, target
VA bytes, relocation rows, both locked Cargo builds and controls. Only
reconstructed code runs. Temporary controls use work/. Reuses the
[block rules observations](../../RE-008-node115-block-rules-and-tc-verify/README.md)
and child-verification replay.

## Observations and comparison

Previously SignedGates::rules supplied the whole decision. In
src/node115-certificate-caller/src/rules.rs replay_rules now routes
the signed destination through proposer, hash checks and certificate calls.
Slot 0x64e64c0 resolves to FDE [0x59d6b80,0x59d70ab).
The successor saturates independently of the stake argument.
0x59d6e7f..0x59d6eb0 writes actual then expected, preserving bytes
41 onward. The insertion key occupies rsp+16..48. The helper at
0x51d28d0 compares 32 bytes via memcmp and returns one on equality.
The simple QC calls 0x595fd20 directly into rbx. For composite parents
0x59d7000 and 0x59d7021 instead reuse rsp+16, first for TC, then
optional QC. Success writes a single byte. Failure copies all 72,
potentially exposing the prior key and proposer scratch in initialized
images. No claim about uninitialized padding.

tests/rules.rs passes 13/13 full records and event traces per profile
through replay_signed and NestedScratch::admission. Includes saturation,
proposer failure and last-byte mismatch before cap, 100/101 hashes,
first duplicate, strict round endpoints, direct ordering and behind,
TC failure, extra QC failure and both composite successes.
Changing cap, lower endpoint or key reuse failed cases 12, 6 and 9.
An initial case 0 with f38 equal to f40 correctly reached stake lookup.
The ordering fixture now uses 4 below 5. Signed and nested replays
passed 2928/2928 and 2816/2816 each. No masks, compiled comparison,
registration or gate. Hash storage is supplied in logical order.
Allocation, unwind, proposer selection, mismatch logging, recovery and
TC internals are external. Next resolve timeout rejection writes at
0x5960390 and their effect on optional QC scratch.
