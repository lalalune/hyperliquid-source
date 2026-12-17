# RE-009 #3923 abci history partition into the producer

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 44fc1b2f70db992ef6f60a71bd7604e006af1d4f. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: before.log is the new history test against base.
Previously only the logical ordered map could be retained by the
producer. In src/node115-digest-reference-handoff/timer.rs the flat
path now uses the same watermark, pending upsert, match word and
saturating cutoff sequence. The live batch is supplied after selection
and assumes an initialized shared cell. See ../split-graph/graph.json
for both split callers. Their non-tree branches at 0x4de461a and
0x4de568a use 0x57f2890, then split a ring of 80-byte records. The
wrapped second slice is searched only if its first unsigned key is
strictly below the threshold. The retained suffix starts at logical
rank zero in its new allocation. The nine payload words remain opaque.

Runtime logs: from repo root run with Python 3.12.3 and assertions

    p=research/work-items/RE-017-node115-digest-reference-handoff
    d=$p/history-partition
    python3 -B "$d/verify.py" | diff -u "$d/results.json" -
    bash "$p/recheck-replay/check.sh"
    (cd src/node115-digest-reference-handoff && cargo test --offline --locked --test history -- --nocapture)

Test results: replay.log keeps versions, comparisons, mutations,
test results and profile completions with project prefix stripped.
50 tests per profile across the two crates and both Clippy runs passed.
The four prior comparison rows in ../single-result/replay.log repeat
including the 286 vs 284 pending search negative. 48,730 new cases
vary capacity, head, length and threshold including unsigned extremes.
They compare complete retained rows against a distance filter and check
capacity, slices, watermark and match word. Cargo locks unchanged.

## Implementation and comparison

Independent MIT count.rs probes the other branch. Both roots directly
call 0x4ca3b70. The +0x37a node counts include internal entries.
After the last child, +0x378 and parent links recover the next slot.
The shorter tree is measured, right on ties. 576 combinations include
inconsistent totals to expose side choice and wrapping subtraction.
This probe walks only constructed live trees. The layout follows
RE-017-node115-tracker-tree-count-walk/windows.txt. No foreign memory
is loaded by the Rust tests.

results.json keeps two-build checks, compiler output as plain hex at
offset zero per record, callers, raw differences including excess bytes,
source hashes and flags. Whole rustc STT_FUNC sections versus whole
FDEs, no masks or relocations. Moving the level increment before the
slot load resolved 22 scheduling differences. All 293 bytes now match
and 293 individual bit flips fail. Existing rust-alloc registration
node115-w5-thinlto-rust-alloc-4ca3b70 covers this address.

The flat search still emits 263 vs 250 bytes. Exploratory opt-level 2,
ThinLTO and fat LTO also yielded 263. A separate short-tail return
using total deque length yielded 247. No search credit, registration
or gate requested. Next resolve the one-element wrapped tail codegen.
Native allocator, prefix destruction, failures, malformed rings,
tree construction and full checkpoint execution remain outside scope.
