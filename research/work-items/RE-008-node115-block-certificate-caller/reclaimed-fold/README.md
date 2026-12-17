# RE-008 #3926 · Reclaimed inline TC children through recovery

Consensus, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 509acd443063fe7a9fc1835bf65a4b6afb28affc. Independent MIT Rust.

## Offline replay

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/reclaimed-fold/check.sh`.
[Raw output](offline.log) retains source and lock hashes, tools, all four
selected FDEs in linked VA coordinates, independent vectors, locked offline
debug and release tests and three failing controls. Only reconstructed Rust
and offline evidence checks execute.

## Child argument and result correspondence

The [outer join](../ring-join/README.md) supplies two inline producers.
0x59df16b and 0x5448031 load pool+520. For mapped slice lengths the
comparison to -1 is false. Both enter with budget equal to worker count,
minimum one, logical and producer lengths equal and migration byte zero.

At 0x5b37bb8 half is floor(length/2). A zero half or exhausted budget
reaches 0x564c120. Otherwise 0x5b37d7b halves budget. Frame+0,+8,+16
point at length, half and the child budget followed by minimum. +24,+32
hold the advanced pointer (104 times half) and remaining count. +80,+88
point at half and child budget. +96,+104 hold original pointer and half.
[0x59ee480,0x59ee52c) selects 0x59e4d50 on current worker TLS.

0x59e4edb..0x59e4f36 loads the +80 group and enters the bridge directly
with zero migration. On matching queued job at 0x59e5007, 0x59e5134
passes the saved first group and zero migration to [0x54468a0,0x5446a40).
It subtracts half, reloads budget and minimum, and enters the same bridge
at 0x5446907. Results occupy offsets 0 and 72 respectively. Thus the
[merge and flag rules](../../RE-008-tc-parallel-abort-115/PROOF.md)
reduce to short circuiting after the first failed fold on this path.
No sibling reads a row after that failure. Every nonempty leaf uses the
[variant-two verifier](../timeout-lane/README.md).

## Comparison and limits

Previously the physical join needed both bridge results supplied externally.
src/node115-certificate-caller/src/timeout_lane.rs now provides a bridge
using initialized leaf scratch, a stable worker count and injected curve.
tests/reclaimed_fold.rs uses a seven-slot ring starting at two with fixed
physical address/count expectations. The independent Python permutation
derives all seven signers and digest preimages crossing 250/251. Three pool
sizes times seven injected failures and one success give 24/24 complete
records and recovery prefixes per profile, 34/34 crate tests per profile.
Odd rounding, omitted budget decay and omitted cancellation all detected.

Ordinary mapped snapshots and locally reclaimed children only. No scratch
initialization inference, stealing, pool runtime, unwind, curve internals,
compiled match, masks, registration or gate claim. Next trace the stolen
inline child entry addressed at 0x59e4e59 and its migration byte.
