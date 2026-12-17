# RE-010 #3924 · Continue registration in two existing height-one trees

Action dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 88cdff1b8f2b834962b8da396b77f87b20f63873 stopped at row 66
(before.log from this probe, PID and traceback removed).

## Evidence

offline.log records ELF VA bounds from readelf -wf and exact instructions.
The code tree branch at 0x3cc9e63 uses count +0x1ee, descends through
+0x1f0 at 0x3cca1f6 and repeats. The nonempty entry calls at 0x370b7ee
and 0x370925e reach insertion and both lengths increment. See mixed-retry
for address descent and paired-tree-write for caller xrefs, live fields,
leaf split conditions and the six initial leaf sizes. The parent tests
at 0x351aa56 and 0x34fb98b distinguish available separator slots from
the full parent path. A full parent still allows a non-splitting write.

The implementation stages both writes and checks fresh destinations
before committing. Python tracks row indices in separate sorted groups
and promotes an old pivot before inserting, using decoded thresholds.
Rust inserts first then partitions. Probe output encodes both headers
and every index allocation in ID order, including string copies. IDs
are big-endian framing and fields are little-endian. The static oracle
compares all bytes in this projection and logs SHA-256 per snapshot
(mode, rows, cumulative address and code splits, digest).

## Reproduce

From root with Python 3.12 and the versions in offline.log. The shared
volume-deque runner compiles only the reconstruction and probe with
rustc --edition=2021 -O.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in paired-tree-continuation mixed-retry paired-tree-write collision-conversion; do
  python3 $p/$k/replay.py | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limits

135 matching snapshots including 132 writes beyond row 65, 35 leaf
splits, 270 duplicate rejections and 135 alias errors with no mutation,
20 instruction corruptions rejected. Opposing monotone orders reach
106 rows each and modular permutations reach 115. The next insertion
in each needs a root split. NeedsGrowthOrTree at that point is a local
coverage limit. All four replays matched before refreshing the live
threshold.rs digest. 15 crate tests passed. make verify catalogue-check
passed at base. Assumes valid sorted trees and successful allocation.
No captured execution, padding identity, normalization, placement or
full gate claim. Next trace parent splitting and new root allocation.
