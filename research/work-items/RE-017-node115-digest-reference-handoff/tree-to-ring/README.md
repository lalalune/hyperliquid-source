# RE-009 #3923 ABCI pending storage transition across replay passes

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 615d30259e1935f69b930dcfe5fd5e2c617fb390.

## Evidence

Change types: non-ui
Proof of change: before.log records the absent PendingStorage API with
tests/transition.rs on base using
`cargo test --locked --offline --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test transition`.
Previously tree scans retained tree storage at every size. The new
replay_pending entry in timer.rs chooses the representation, performs
the small-map transition before queue draining and uses the converted
entries on subsequent passes. Direct tree-only callers keep their API.
Runtime logs: offline.log records versions, raw ELF VA disassembly, checks,
comparison hashes and test runs with checkout path and trailing blanks
removed. The first draft shell loop had a syntax error before the new
checks ran. The complete rerun uses the corrected check.sh. Static only.
Test results: from repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/tree-to-ring/check.sh`.
105 two-pass cases, 15 additional mutation checks, prior 60 tree and
108 ring comparisons, 27 tests per profile and Clippy passed.

## Target and mapping

The flat-replay bindings include the complete 0x4de0540 FDE. Following
the iterator loop, 0x4de0792 reloads +0x18. The sentinel test and unsigned
setb against 32 both have to hold. At 0x4de0806 this remaining count
populates iterator +0x40. 0x5b86860 allocates 24 times that count.
The zero case uses a dangling aligned value 8. At 0x5b869e3..0x5b869f4
the three returned words are allocation count, pointer and copied count.
0x4de081a..0x4de083a inserts a zero head between pointer and length,
and 0x4de08c6..0x4de08d7 installs the descriptor. For an existing ring,
0x4de0603 fails the sentinel test and preserves capacity even when empty.

For valid ordered nodes, the initial +0xe8 descent and leaf index increment
visit the leftmost keys first. Exhaustion resumes at the parent edge
(+0xe4), skipping exhausted ancestors. Returning a separator schedules
the leftmost record of its right child (+0xf0 + 8*i). Thus the next record
in each case is the in-order successor, assuming correct links and counts.
The iterator decrements +0x40 once per result. The builder stops on a
zero first clock word at 0x5b86998. Validated dates have nonzero ordinal,
so under these assumptions copied count equals surviving count.

## Comparison limits

The Python oracle uses synthetic node IDs, separate key and clock arrays,
parent edges and up to three leaves. It checks the 20 defined bytes per
record, both sink sequences, comparison results and descriptor counts
for survivors 0..34 crossed with 0, 1 and 33 removals. Initial counts
crossing 32 and exact 32 distinguish pre-scan and inclusive decisions.
Corrupting a separator date truncates the builder oracle and flipping
a fraction changes the slot. Rust rejects malformed dates before mutation.
The final four bytes are zeroed locally and excluded from comparison.
Allocation identity, cleanup, exceptions, real checkpoint reachability
and byte equivalence remain open. No registration or gate requested.
Next trace pending insertion and the reverse transition into tree storage.
