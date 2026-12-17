# RE-009 #3923 abci single selection into the next history batch

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at f169e0788fbb9f72dbaf48028c2f4b1295b984f8. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: before.log captures the new test against base with the
focused cargo test in check.sh (checkout prefix removed). apply_single
could only update a BTreeMap. apply_single_history now installs a tree
or flat suffix directly into the representation consumed by the batch.
Both entry points share the status and mismatch branch.

Runtime logs: from repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/single-history/check.sh`.
replay.log selects hashes, versions, call bytes, mutation results,
test summaries and two-build comparison rows (target VA, compiler
length, different offsets count, compiler SHA256, rejected mutations).

Test results: 135 transitions, 53 tests per profile across two crates,
both Clippy checks passed. Replay checks ../single-result/static.log
anchors via its verifier, both sibling paths in ../history-demotion/anchors.json
and the existing split graph. No changes to Cargo locks or profiles.
The rank and count matches reproduced, four unequal bodies remain.
No normalization, new byte registration or gate.

## Mapping and limits

0x5afaca4..0x5afacaf saturates the submitted height minus 50000.
0x5afacce and 0x5376580 take the sibling of the batch split, replacing
tracker +24 at 0x53765b4. The 31/32 decision thus matters on a single
result too. The test keeps keys by distance from the submitted height,
checks every payload word, then consumes a batch cutoff of 37. It
varies the stop marker and its neighbors, both digest lanes and the
unsigned height extremes. A stop skips even a damaged digest. A live
mismatch records 10 before forcing and still retains the suffix.

Valid ordered input after admission, stable context, normal helpers and
successful allocations assumed. Prefix processing, native drop and
pointer identity remain open. Next connect recheck to retention on
owned support entries without external key staging.
