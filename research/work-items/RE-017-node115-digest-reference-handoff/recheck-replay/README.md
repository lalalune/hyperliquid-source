# RE-009 #3923 ABCI vote history through recheck and replay

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base a45a3c985f1f66708a8227a61883899971ffeb14. Static ELF virtual addresses.

## Evidence

Change types: non-ui
Proof of change: before.log records cargo test --offline --locked
--manifest-path src/node115-digest-vote-admission/Cargo.toml --test batch
with the new test and local dev dependency on base. Previously the producer
could only split a reduced replay projection using supplied raw rows.
PendingProducer::apply_selected now splits the vote history itself,
preserving both support maps on every retained height. The raw entry
point still checks the stop marker before yielding each key.
Test results: run bash research/work-items/RE-017-node115-digest-reference-handoff/recheck-replay/check.sh
from root. Both profiles passed 31 handoff and 15 vote tests each,
both Clippy checks passed. All 22 new instruction mutations rejected.
Runtime logs: offline.log retains versions, focused byte checks, FDEs,
test outcomes and comparison summaries, omitting duplicate prior listings,
local path prefixes and trailing spaces. Diff lines starting with
105 two-pass, upsert, producer or the JSON target field against
../producer-retention/offline.log. All four identical on replay, including
the 286 versus 284 negative. The separate foundation-map-search record
144 already covers 0x57f95d0 as rust-alloc. No new registration.

## Tracker identity and limits

0x5afa3c4 saves the tracker in callee-saved r15 and 0x5afa3cc passes it
to 0x5373e40. This reads +24, saves the iterator value pointer and writes
the selected entry through that pointer. Result length store +16 lands
at caller stack +112. Only after return does the caller start its
104-byte stride. 0x5afa4ba takes +96 on that tracker for the pending
update. 0x5afa501 passes the original tracker to 0x5376f80, which uses
+24 for the split and reinstalls both halves of the suffix descriptor.
See the recheck-rows and producer-retention packets for the complete
producer and caller listings. This supports one mutable history across
both phases assuming the normal ABI, valid maps and no intervening writes.

tests/batch.rs inserts three competing digests in reverse order at five
heights under fraction 1, then rechecks at 0.5. Long weight is one
of one. The first candidate has no eligible short key. Where enabled,
both later candidates have one of one and digest 2 wins. Eight upper
heights including u64::MAX times 32 eligibility patterns times two
registry states give 512 cases. The oracle uses distance from the last
winner and explicitly retains higher unselected heights. A second scan
must be empty. Only retained registered rows reach the sink. A forced
mismatch at height 5 terminates comparisons while preserving later pairs.

The vote crate uses a local test-only dependency. The test projects
surviving long keys for the replay API. Only live rows from a completed
selection are supplied directly. Normal allocation, resolved eligibility,
stable materialized contexts and zero delay are premises. Failed helper
effects, physical clone layout, native context changes, the diagnostic
branch at 0x5afa4af and whole-body identity remain open. No captured
execution or full gate. Next trace the nonzero diagnostic branch to its
rejoin or alternate exit before attributing the same updates to it.
