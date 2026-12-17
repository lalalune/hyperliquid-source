# RE-009 #3923 ABCI flat pending storage through replay

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 33e0c563a22a32095fa6ead1737c30dee6dac5d1.

## Evidence

Change types: non-ui
Proof of change: before.log shows the missing PendingRing API on base with
tests/flat.rs added. Reproduce with
`cargo test --locked --offline --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test flat`.
timer.rs now handles both physical wrapping and displaced slots through
the alternate callback, membership filtering, full sink and replay prefix.
Runtime logs: offline.log retains tool versions, target bytes, FDEs,
relocations, synthetic comparison hashes and tests. Checkout path redacted,
trailing blanks stripped. No target execution.
Test results: run
`bash research/work-items/RE-017-node115-digest-reference-handoff/flat-replay/check.sh`
from repository root. All 108 flat scans (48888 active keys), the earlier
60 tree scans, 25 tests per profile and Clippy passed. Six behavioral
controls distinguished and 16 additional instruction mutations rejected.

## Observations and projection

ELF VAs and complete FDE bytes are bound in verify.py. The four earlier
flat packets replayed by check.sh anchor the two physical scans and row.
0x5afa044 passes tracker +0x60, using +0x78 for both count and initial
excess above 1000. 0x4de0562 selects the flat arm for a non-sentinel
first word. Both 0x57f16f7 and 0x57f178c call 0x57d44d0 with a key at
+0 and packed insertion at +8. Six indirect calls resolve to the same
duration, addition and day helpers as the tree. 0x459718 supplies 60.0,
0x4679d0 the fallback. Primary hit, miss and charged secondary all join
the zero return at 0x57d4a48. Context +0x20 supplies the registry owner
whose +0x58 is read at 0x57d472c. Queue growth and opaque member values
remain outside scope.

For each keeper after a hole, 0x57f17dc..0x57f1812 exchanges 16+8 bytes,
including the unused tail. This rotates the displaced removals in FIFO
order. The oracle uses that rotation independently of Rust swaps, plus
the clock-replay deadline and membership oracle in descending synthetic
ring order. The harness checks all slots including two inactive guards,
head, count, digest values and comparisons. It distinguishes sorting,
copy-only compaction, primary budget consumption, missing filtering,
early sink termination and exclusive maturity. Descending keys and large
flat counts stress the helper without asserting reachable map states.
Assume stable context, valid allocation and normal calls. Invalid clock
and bounds rejection are API safeguards. No compiler byte comparison,
placement registration or full gate. Next connect post-tree counts below
32 to the flat representation.
