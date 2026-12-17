# RE-008 #3928 | Rank active staking owners before the row cap

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae16879724ace1d3bd03af3cc19a0bbfcb98cac5. The prior
eligibility-prefix implementation required externally ranked input.
src/node115-staking/src/snapshot.rs now consumes the resolved epoch map
and passes snapshot/rank.rs output through the existing eligibility filter.
tests/ranking.rs exercises the resulting signer weights and vote.

## Reproduce

From the repository root with rustc 1.95.0 on x86-64 Linux run
`bash research/work-items/RE-008-node115-staking-crate-map/active-owner-ranking/replay.sh work/rank-replay`.
Compare comparison.json and the hex files with the output directory.
offline.log contains tool versions, input digests, raw static excerpts
and offline results. Only reconstructed Rust and tests execute.

## Evidence

ELF VAs. FDEs and section coordinates are in the log. The collector
at 0x3d70a50 called by 0x4224c9b reads the first qword of each 16-byte
value (tree iterator 0x37c30cf or 40-byte ring row +24) at 0x3d70ad5
and 0x3d70c91. The decrement at 0x42259f2 through 0x4225a1a writes
the reduced current balance to +8 and lowers +0 only on unsigned borrow
from the comparison. This supports the epoch minimum field attribution.

0x4224cf9 skips sorting below two. For 2 through 20 the loop at 0x4225793
calls 0x4362d10. The full FDE ends at 0x43632a3. Protected tree hits
clear DIL and CL at 0x4362e09 and 0x4362f11. Unequal bits shift when
the incoming owner is protected and the predecessor is ordinary.
For equal bits 0x4362f4a sets below on predecessor versus incoming
weight. Ties shift only on negative memcmp(incoming, previous, 20)
through GOT 0x64dfb50. The inner shift repeats those decisions at
0x436321a and 0x4362fc0. For 21 or more, 0x4225852 resolves via
0x64e9100 to 0x36ea3e0 then 0x36ea487 calls 0x3e1cc70. The same
boolean, unsigned and address comparison sequence appears at 0x3e1d10e.
The logical ordering for larger sets is inferred from this sequence.
Further merge and partition helpers remain open.

## Implementation and comparison

Change types: non-ui
Test results: replay.sh passed 82 crate tests and 12 Python checks including four Rust reruns. make verify passed before packet staging. make catalogue-check reported stale README.md.
Proof of change: 19712 release outputs agreed with the insertion model using pinned target instructions. Sizes include 20/21 and 64/65, shared 19-byte prefixes, absent profiles, high-bit amounts, zero and unlimited caps. All 23 instruction mutations rejected. At 19 through 22 rows a protected minimum of one and a tied ordinary minimum of four yield 200 and 800 signer weights. The excluded signer cannot vote and the winning signer triggers jail.
Runtime logs: offline.log and comparison.json. Raw compiler sections are in off.hex, thin.hex and thin_repeat.hex.

## Results and limitations

One unmatched rust-core insert_tail specialization with the local key.
For the controller, use thin.hex offset 0 length 1342 versus 1427 at
0x4362d10, extent-mismatch only. Two thin builds agree. Without LTO the
symbol spans 1297 bytes. The standalone module build used LLVM inline
threshold 500 to expose insert_tail separately. No masks, placement,
aligned credit or gate request. Calls to memcmp remain relocations.
The separate driftsort_main already has a shared registry entry.
Next trace the exact epoch lookup and origin of the optional cap at
the caller of 0x4224b30.
