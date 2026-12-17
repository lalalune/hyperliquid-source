# RE-009 #3923 ABCI packed pending-tree decisions and digest handoff

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 0a6b97a742261a84b9b660fd1e4c299b77935fae.

## Evidence

Change types: non-ui
Test results: Run from repository root with
`bash research/work-items/RE-017-node115-digest-reference-handoff/packed-timer/check.sh`.
The parent verifier passed, as did 17 tests per Cargo mode, Clippy,
23 new mutation controls and 114300 decision comparisons. The source
manifest was refreshed after replay. make verify catalogue-check passed.
Runtime logs: offline.log records tools, FDEs, selected ELF VA ranges,
raw bytes, branches, fallback data, differential output digest and tests.
Only the independent Rust and static analysis scripts run.
Proof of change: the parent Rust projection required the caller to
choose every height. The new timer module accepts native comparison
words and both fallback choices, scans pending heights in key order
and passes primary hits to the existing remap and queue logic.
The 1002-entry fixture includes a miss, an empty remap, prequeued data,
two secondary removals, exhausted room and a subsequent primary hit.
The six removals leave 996 pending entries and unchanged vote history.

## Static basis

Credit RE-017-node115-replay-timer-branches, replay-budget-map-identity,
tree-missing-digest-removal and offline-timer-budget under the same
RE-017-node115 prefix for the earlier branch, alias and normalized-time
work. The parent packet binds extraction and filtering.

0x5afa044..0x5afa0a5 snapshots saturating count minus 1000 and a separate
zero counter. 0x4de0786 calls the tree traversal. At 0x51522ca and
0x515244b the constructed first dword compares signed. The two fallback
routes instead load the same three words from 0x4679d0, including when
the helper returns zero. Both compare the first word with SETGE, then
use SETAE and unsigned last-word branches, inclusive on equality.
The fallback can therefore mature at equality. Treating it as an
unconditional skip would change decisions.

Primary success reaches 0x51525bb and the missing sentinel still takes
0x51525c9 to removal. Secondary success tests used below budget at
0x51524a8 and increments only on that edge at 0x515269d. Both join
0x51527e9, decrement pending length and call 0x4d31c60. Rust tracks
remaining room instead of a separate used count. The comparison oracle
uses the subtraction sign and overflow bits for SETGE and unsigned
borrow for the following words. It checks three decisions per sequence
across sign boundaries, both fallbacks and initial lengths 999 to 1003.
Inputs deliberately include non-calendar dwords to distinguish signedness.

## Limits

Assumes valid ordered tree traversal to completion, ordinary helper
returns and stable registry. This is an isolated API in the handoff
crate. No change to the broader ABCI engine or normalized-clock adapter.
Threshold arithmetic from insertion time and delay, flat compaction,
native node balancing and runtime reachability remain outside this test.
Next bind both constructed thresholds to native date and duration helpers.
No byte registration, identity or full gate claim.
