# RE-009 #3923 abci vote history through tree demotion

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 550e771f1350443eb80cad224504acd5e75fd6bd. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: before.log records the new demotion test against base.
The previous producer needed a fixed choice of map or deque throughout
a batch. src/node115-digest-reference-handoff/timer.rs now keeps
the representation returned by each split for the next producer row.
It shares the stop test on 104-byte rows and the existing update order.

Runtime logs: from repository root with Python assertions enabled

    p=research/work-items/RE-017-node115-digest-reference-handoff
    q=$p/history-demotion
    python3 -B "$q/verify.py" | diff -u "$q/anchors.json" -
    bash "$q/check.sh"
    cargo test --manifest-path src/node115-digest-reference-handoff/Cargo.toml --locked --offline --test demotion -- --nocapture

Test results: replay.log selects versions, comparisons and profile
results. 52 tests per profile across two crates and both Clippy checks.
The last command alone produced before.log before implementation
(project prefix removed). No lock changes. check.sh keeps the previous
263 vs 250 rank negative and 293-byte count match, checking every
field except substituting the replayed timer source hash in memory.

## Implementation and comparison

anchors.json records six complete FDE hashes and 42 selected instructions
with last-byte corruption controls. The callers install the split result
at tracker +24. Both roots compare the old count in rax and new count
in r13 independently against 31. Each small tree takes its own builder.
Even the empty path at 0x4de572c supplies zero counts to both decisions.
See ../split-graph for branch pairing. Both builders call 0x51e32b0.
The existing tracker-iterator-first and tracker-iterator-ascent anchors
support the ascending traversal premise for valid trees. A null iterator
result ends output. A value starting with 2^63+1 stops before the store,
leaving capacity at the input count and length at the copied count.
This check applies during conversion only. Production reachability of
that value is unknown. Keys and the other eight words do not select it.

3,933 cases vary both counts independently and put a stop at each
position or nowhere. Range queries check all nine words and side
descriptors. A recheck at keys 50033, 50034 and 50037 retains 32,
31 then 28 rows, with a higher watermark and a fourth-row stop.
The bound uses each key, including when below the maximum.

No complete builder or iterator byte match claimed here. Tree balancing,
allocator and cleanup effects, invalid descriptors and the removed
prefix's downstream use remain outside the projection. No registration
or gate requested. Next compare the actual iterator emitted by demote
with the complete 0x51e32b0 FDE and identify its dependencies.
