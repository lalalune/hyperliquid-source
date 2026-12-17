# RE-010 #3924 · Continue registration after root promotion

Action dispatch and handlers. Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a8e93d8ca95274e183949f58dcb29bee6da30625. Independent Rust under
src/node115-referral-code/index/insert/threshold.rs and threshold/branch.rs,
respectively SHA-256
818ccb7f6beab076edcab51b6e504811664f98296fcb390be7d7721d82fc4484 and
6f7cb00097c3af4052536d846173eb2c83fedee5323b15961580fe95927d7df2.

## Evidence

offline.log contains readelf -wf FDE bounds and raw ELF VA disassembly
(file offsets VA minus 4096). Address entry descends at 3ccbaaf and
loops to 3ccba36. See root-promotion for code descent 3cca1f6, insertion
callers 370b7ee and 370925e, separator choices and new root allocation.
After splitting an internal node, 351b33d and 34fbe37 load parent pointers
from +370 hex and +0. Non-null parents re-enter the same insertion loop
at 351a9f0 or 34fb970. With space, the next edge and count are stored at
351ac25/351ac2d and 34fc0a9/34fc0b1, then child links are repaired.
This supports repeated propagation until a nonfull ancestor or a new root.

Rust records the descent, stages each promoted row from leaf upwards,
and applies only after validation across both indexes. Snapshot checks
for cycles, counts, nonroot occupancy, backlinks and allocation aliases
are local input safeguards. Reserve IDs after the leaf sibling are used
bottom up, including the final root if needed. The 7-ID per-side reserve
is a local limit. Valid sorted inputs and successful allocation assumed.

## Reproduce

Repository root, Python 3.12, GNU readelf and Capstone as logged by
root-promotion, rustc --edition=2021 -O via volume-deque. Offline only.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in cascading-insert root-promotion paired-tree-continuation mixed-retry paired-tree-write collision-conversion; do
  python3 $p/$k/replay.py | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

before.log contains stop lines from volume-deque/replay.py run_probe
with probe.rs on base. The five orders stopped at 107/107/113/107/116.
All reach 200. The root-promotion oracle matches 680/680 full paired
snapshots (mode, rows, heights, SHA-256 of serialized projection),
including 450 additional writes. 1360 duplicate rejections, 680 copy
aliases and ten root aliases left snapshots unchanged. 14 instruction
corruptions rejected here plus 48 in root-promotion.

deep.rs uses increasing big-endian addresses and decreasing fixed-width
codes. A separate Python recurrence tracks extreme child occupancy
starting at the verified bulk layout, carrying overflow to the next
level with counts cap minus old pivot on the right and pivot plus one
on the left. 1672/1672 paths match through 900 rows. Height three at
646 (code) and 652 (address). Missing root reserve, repeated sibling ID
and damaged parent link checked on both transitions. 1800 final lookups
passed. This deeper check covers counts and membership only. All six
replays matched before refreshing live hashes. 15 crate tests passed.
Base make verify passed, catalogue-check reported stale shared README.md.

No captured execution, allocator or unused-byte identity, compiled comparison,
normalization, registration or full gate requested. Next compare all live
values and moved links at height three under nonmonotone insertion.
